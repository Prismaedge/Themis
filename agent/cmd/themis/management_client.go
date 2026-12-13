// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const sicVersion = "THEMIS-SIC-v1"

type sicIdentity struct {
	EndpointID    string `json:"endpoint_id"`
	PrivateKeyPEM string `json:"private_key_pem"`
	PublicKeyPEM  string `json:"public_key_pem"`
	Fingerprint   string `json:"key_fingerprint"`
}

func defaultSICIdentityPath() string {
	if path := strings.TrimSpace(os.Getenv("THEMIS_SIC_IDENTITY_FILE")); path != "" {
		return path
	}
	if root := os.Getenv("ProgramData"); root != "" {
		return filepath.Join(root, "Themis", "sic-identity.json")
	}
	root, err := os.UserConfigDir()
	if err != nil {
		return filepath.Join(".", "themis-sic-identity.json")
	}
	return filepath.Join(root, "Themis", "sic-identity.json")
}

func parseSICIdentity(identity *sicIdentity) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode([]byte(identity.PrivateKeyPEM))
	if block == nil {
		return nil, fmt.Errorf("invalid SIC private key PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse SIC private key: %w", err)
	}
	privateKey, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("SIC private key must be Ed25519")
	}
	if identity.EndpointID == "" || len(privateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("incomplete SIC endpoint identity")
	}
	return privateKey, nil
}

func loadSICIdentity(path string) (*sicIdentity, ed25519.PrivateKey, error) {
	if path == "" {
		path = defaultSICIdentityPath()
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read SIC identity: %w", err)
	}
	var identity sicIdentity
	if err := json.Unmarshal(data, &identity); err != nil {
		return nil, nil, fmt.Errorf("decode SIC identity: %w", err)
	}
	privateKey, err := parseSICIdentity(&identity)
	if err != nil {
		return nil, nil, err
	}
	return &identity, privateKey, nil
}

func managementTLSConfig() (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: strings.TrimSpace(os.Getenv("THEMIS_MANAGEMENT_TLS_SERVER_NAME"))}
	caFile := strings.TrimSpace(os.Getenv("THEMIS_MANAGEMENT_CA_FILE"))
	if caFile != "" {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		data, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read Management CA: %w", err)
		}
		if !roots.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("Management CA contains no certificates")
		}
		config.RootCAs = roots
	}
	certFile, keyFile := os.Getenv("THEMIS_MANAGEMENT_CERT_FILE"), os.Getenv("THEMIS_MANAGEMENT_KEY_FILE")
	if (certFile == "") != (keyFile == "") {
		return nil, fmt.Errorf("both Management client certificate and key are required")
	}
	if certFile != "" {
		certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load Management client certificate: %w", err)
		}
		config.Certificates = []tls.Certificate{certificate}
	}
	return config, nil
}

func canonicalSICRequest(method, target, timestamp, nonce string, body []byte) []byte {
	digest := sha256.Sum256(body)
	return []byte(strings.Join([]string{sicVersion, strings.ToUpper(method), target, timestamp, nonce, hex.EncodeToString(digest[:])}, "\n"))
}

type sicRoundTripper struct {
	base       http.RoundTripper
	endpointID string
	privateKey ed25519.PrivateKey
}

func (transport *sicRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	clone := request.Clone(request.Context())
	clone.Header = request.Header.Clone()
	var body []byte
	if request.Body != nil {
		if request.GetBody == nil {
			return nil, fmt.Errorf("SIC request body is not replayable")
		}
		reader, err := request.GetBody()
		if err != nil {
			return nil, err
		}
		body, err = io.ReadAll(io.LimitReader(reader, 100<<20))
		closeErr := reader.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
	}
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, err
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	target := request.URL.EscapedPath()
	if target == "" {
		target = "/"
	}
	if request.URL.RawQuery != "" {
		target += "?" + request.URL.RawQuery
	}
	signature := ed25519.Sign(transport.privateKey, canonicalSICRequest(request.Method, target, timestamp, nonce, body))
	clone.Header.Set("X-Themis-Endpoint-Id", transport.endpointID)
	clone.Header.Set("X-Themis-Timestamp", timestamp)
	clone.Header.Set("X-Themis-Nonce", nonce)
	clone.Header.Set("X-Themis-Signature", base64.StdEncoding.EncodeToString(signature))
	return transport.base.RoundTrip(clone)
}

func managementLoopback(parsed *url.URL) bool {
	host := parsed.Hostname()
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
}

func managementHTTPClient(rawURL string, timeout time.Duration) (*http.Client, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil {
		return nil, fmt.Errorf("invalid Management URL")
	}
	if os.Getenv("THEMIS_MANAGEMENT_REQUIRE_HTTPS") == "1" && parsed.Scheme != "https" && !managementLoopback(parsed) {
		return nil, fmt.Errorf("Management HTTPS is required")
	}
	tlsConfig, err := managementTLSConfig()
	if err != nil {
		return nil, err
	}
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.TLSClientConfig = tlsConfig
	var transport http.RoundTripper = base
	identity, privateKey, err := loadSICIdentity("")
	if err != nil {
		return nil, err
	}
	if identity != nil {
		if parsed.Scheme != "https" && !managementLoopback(parsed) {
			return nil, fmt.Errorf("SIC endpoint communication requires Management HTTPS")
		}
		transport = &sicRoundTripper{base: base, endpointID: identity.EndpointID, privateKey: privateKey}
	}
	return &http.Client{Transport: transport, Timeout: timeout}, nil
}

func generateSICIdentity(endpointID string) (*sicIdentity, ed25519.PrivateKey, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, nil, err
	}
	publicDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, nil, err
	}
	fingerprint := sha256.Sum256(publicDER)
	return &sicIdentity{
		EndpointID:    endpointID,
		PrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})),
		PublicKeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})),
		Fingerprint:   hex.EncodeToString(fingerprint[:]),
	}, privateKey, nil
}

func saveSICIdentity(path string, identity *sicIdentity) error {
	if path == "" {
		path = defaultSICIdentityPath()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(identity)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".sic-identity-*")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func enrollSIC(ctx context.Context, managementURL, identityPath string) (*sicIdentity, error) {
	activation := strings.TrimSpace(os.Getenv("THEMIS_ACTIVATION_TOKEN"))
	if activation == "" {
		return nil, fmt.Errorf("THEMIS_ACTIVATION_TOKEN is required")
	}
	hostname, _ := os.Hostname()
	if hostname == "" {
		return nil, fmt.Errorf("endpoint hostname is unavailable")
	}
	identity, _, err := generateSICIdentity(hostname)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(map[string]any{
		"endpoint_id": hostname, "hostname": hostname, "activation_token": activation,
		"public_key_pem": identity.PublicKeyPEM, "version": agentVersion, "os": platformDescription(), "user": endpointUser(), "ip_addresses": endpointIPs(),
	})
	if err != nil {
		return nil, err
	}
	endpoint := managementEndpointURL(managementURL, "/api/endpoints/enroll")
	parsedEndpoint, err := url.Parse(endpoint)
	if err != nil || (parsedEndpoint.Scheme != "https" && !managementLoopback(parsedEndpoint)) {
		return nil, fmt.Errorf("endpoint enrollment requires Management HTTPS")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	client, err := managementHTTPClient(endpoint, 15*time.Second)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return nil, fmt.Errorf("endpoint enrollment returned HTTP %d", response.StatusCode)
	}
	var result struct {
		EndpointID  string `json:"endpoint_id"`
		Fingerprint string `json:"key_fingerprint"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result); err != nil {
		return nil, err
	}
	if result.EndpointID != hostname || result.Fingerprint != identity.Fingerprint {
		return nil, fmt.Errorf("endpoint enrollment identity mismatch")
	}
	if err := saveSICIdentity(identityPath, identity); err != nil {
		return nil, fmt.Errorf("save SIC identity: %w", err)
	}
	return identity, nil
}

func enrollCommand(args []string) error {
	flags := flag.NewFlagSet("enroll", flag.ContinueOnError)
	managementURL := flags.String("management-url", "", "Themis Management event ingestion endpoint")
	identityPath := flags.String("identity-file", defaultSICIdentityPath(), "Protected endpoint identity output path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *managementURL == "" {
		return fmt.Errorf("--management-url is required")
	}
	identity, err := enrollSIC(context.Background(), *managementURL, *identityPath)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"endpoint_id": identity.EndpointID, "key_fingerprint": identity.Fingerprint, "trust": "established"})
}
