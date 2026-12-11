// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/gobwas/ws"
)

func TestConnectTLSInterceptWebSocketUpgradeUsesWSHandler(t *testing.T) {
	backend, upstreamCA := newIPv4TLSServerForHost(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := ws.HTTPUpgrader{}
		conn, _, _, err := upgrader.Upgrade(r, w)
		if err != nil {
			t.Errorf("backend upgrade: %v", err)
			return
		}
		_ = conn.Close()
	}), "localhost")
	defer backend.Close()
	backendPool := x509.NewCertPool()
	backendPool.AddCert(upstreamCA)
	proxyAddr, roots, cleanup := setupForwardProxyWithTLS(t, func(cfg *config.Config) {
		cfg.Enforce = new(bool)
		cfg.ObserveCore = true
		cfg.WebSocketProxy.Enabled = true
	}, backendPool)
	defer cleanup()

	_, port, err := net.SplitHostPort(backend.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	target := net.JoinHostPort("localhost", port)
	tlsConn, reader, _ := dialTLSRateLimitTunnel(t, proxyAddr, target, "localhost", roots, 1, false)
	defer tlsConn.Close()
	upgradeReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+target+"/socket", nil)
	if err != nil {
		t.Fatal(err)
	}
	upgradeReq.Header.Set("Connection", "Upgrade")
	upgradeReq.Header.Set("Upgrade", "websocket")
	upgradeReq.Header.Set("Sec-WebSocket-Version", "13")
	upgradeReq.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	if err := upgradeReq.Write(tlsConn); err != nil {
		t.Fatalf("write WebSocket upgrade: %v", err)
	}
	response, err := http.ReadResponse(reader, upgradeReq)
	if err != nil {
		t.Fatalf("read WebSocket upgrade: %v", err)
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("upgrade status = %d, want 101; body=%s", response.StatusCode, body)
	}
}
