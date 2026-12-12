package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBrowserRouteRequiresToken(t *testing.T) {
	t.Setenv("THEMIS_API_TOKEN", "test-token")
	local := &localInspectionServer{}
	local.browser = newBrowserObservationHandler(nil, local)
	request := httptest.NewRequest(http.MethodPost, "/v1/browser/observations", strings.NewReader(`{"schema_version":1}`))
	response := httptest.NewRecorder()
	local.browser.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d", response.Code)
	}
}

func TestBrowserRoutePaused(t *testing.T) {
	t.Setenv("THEMIS_API_TOKEN", "test-token")
	local := &localInspectionServer{}
	local.browser = newBrowserObservationHandler(nil, local)
	local.SetPaused(true)
	request := httptest.NewRequest(http.MethodPost, "/v1/browser/observations", strings.NewReader(`{}`))
	request.Header.Set("Authorization", "Bearer test-token")
	response := httptest.NewRecorder()
	local.browser.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d", response.Code)
	}
}
