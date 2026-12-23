package management

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestStartOAuthV8AnthropicDeviceOS(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	h := NewHandler(&config.Config{AuthDir: dir}, "", nil)

	// 1. GET with device_os query param
	w1 := httptest.NewRecorder()
	c1, _ := gin.CreateTestContext(w1)
	c1.Request = httptest.NewRequest(http.MethodGet, "/v8/management/oauth/auth-url?provider=claude&device_os=Windows", nil)
	h.StartOAuthV8(c1)
	if w1.Code != http.StatusOK {
		t.Fatalf("GET device_os=Windows status=%d body=%s", w1.Code, w1.Body.String())
	}
	var resp1 map[string]any
	if err := json.Unmarshal(w1.Body.Bytes(), &resp1); err != nil {
		t.Fatal(err)
	}
	if resp1["device_os"] != "Windows" {
		t.Fatalf("expected device_os=Windows in response, got %+v", resp1)
	}
	if state, _ := resp1["state"].(string); state != "" {
		// Verify live PATCH UpdateOAuthSessionDeviceOS switches pending session to MacOS
		wPatch := httptest.NewRecorder()
		cPatch, _ := gin.CreateTestContext(wPatch)
		cPatch.Request = httptest.NewRequest(http.MethodPatch, "/v8/management/oauth/session-device-os", bytes.NewBufferString(`{"state":"`+state+`","device_os":"macos"}`))
		cPatch.Request.Header.Set("Content-Type", "application/json")
		h.UpdateOAuthSessionDeviceOS(cPatch)
		if wPatch.Code != http.StatusOK {
			t.Fatalf("PATCH session-device-os status=%d body=%s", wPatch.Code, wPatch.Body.String())
		}
		if got := GetOAuthSessionDeviceOS(state); got != "MacOS" {
			t.Fatalf("GetOAuthSessionDeviceOS(%q) = %q, want MacOS", state, got)
		}
		CancelOAuthSession(state)
	}

	// 2. POST JSON with device_os
	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	body := bytes.NewBufferString(`{"provider":"claude","device_os":"macos,default"}`)
	c2.Request = httptest.NewRequest(http.MethodPost, "/v8/management/oauth/auth-url", body)
	c2.Request.Header.Set("Content-Type", "application/json")
	h.StartOAuthV8(c2)
	if w2.Code != http.StatusOK {
		t.Fatalf("POST device_os=macos,default status=%d body=%s", w2.Code, w2.Body.String())
	}
	var resp2 map[string]any
	if err := json.Unmarshal(w2.Body.Bytes(), &resp2); err != nil {
		t.Fatal(err)
	}
	if resp2["device_os"] != "MacOS,default" {
		t.Fatalf("expected canonicalized device_os=MacOS,default, got %+v", resp2)
	}
	if state, _ := resp2["state"].(string); state != "" {
		CancelOAuthSession(state)
	}

	// 3. Invalid device_os rejected with 400
	w3 := httptest.NewRecorder()
	c3, _ := gin.CreateTestContext(w3)
	c3.Request = httptest.NewRequest(http.MethodGet, "/v8/management/oauth/auth-url?provider=claude&device_os=InvalidOS", nil)
	h.StartOAuthV8(c3)
	if w3.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid device_os, got %d body=%s", w3.Code, w3.Body.String())
	}
}
