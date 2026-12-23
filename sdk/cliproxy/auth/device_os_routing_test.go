package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestAuthDeviceOSRoutingEligibility(t *testing.T) {
	macAuth := &Auth{
		ID:       "claude-mac.json",
		Provider: "claude",
		Metadata: map[string]any{"type": "claude", "device_os": "MacOS"},
	}
	winAuth := &Auth{
		ID:       "claude-win.json",
		Provider: "claude",
		Metadata: map[string]any{"type": "claude", "device_os": "Windows"},
	}
	defaultMacAuth := &Auth{
		ID:       "claude-mac-default.json",
		Provider: "claude",
		Metadata: map[string]any{"type": "claude", "device_os": "MacOS,default"},
	}
	unpinnedAuth := &Auth{
		ID:       "claude-any.json",
		Provider: "claude",
		Metadata: map[string]any{"type": "claude"},
	}

	// 1. MacOS header selects only MacOS and unpinned auths
	macOpts := cliproxyexecutor.Options{Headers: withClientDeviceOSHeader(nil, "MacOS")}
	macElig := authSelectionEligibilityForRequest(context.Background(), macOpts)
	if !macElig.allows(macAuth, "claude-opus-5-6") {
		t.Fatalf("expected macAuth allowed for MacOS")
	}
	if macElig.allows(winAuth, "claude-opus-5-6") {
		t.Fatalf("expected winAuth rejected for MacOS")
	}
	if !macElig.allows(unpinnedAuth, "claude-opus-5-6") {
		t.Fatalf("expected unpinnedAuth allowed for MacOS")
	}

	// 2. Windows header via gin.Context (without opts.Headers) selects only Windows
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	gc, _ := gin.CreateTestContext(w)
	gc.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	gc.Request.Header.Set("X-Stainless-OS", "Windows")
	winCtx := context.WithValue(context.Background(), "gin", gc)
	winElig := authSelectionEligibilityForRequest(winCtx, cliproxyexecutor.Options{})
	if winElig.allows(macAuth, "claude-opus-5-6") {
		t.Fatalf("expected macAuth rejected for Windows")
	}
	if !winElig.allows(winAuth, "claude-opus-5-6") {
		t.Fatalf("expected winAuth allowed for Windows")
	}
	if winElig.allows(defaultMacAuth, "claude-opus-5-6") {
		t.Fatalf("expected MacOS,default rejected for Windows")
	}

	// 3. Linux header matches neither MacOS nor Windows pinned auths
	linuxOpts := cliproxyexecutor.Options{Headers: withClientDeviceOSHeader(nil, "Linux")}
	linuxElig := authSelectionEligibilityForRequest(context.Background(), linuxOpts)
	if linuxElig.allows(macAuth, "claude-opus-5-6") || linuxElig.allows(winAuth, "claude-opus-5-6") || linuxElig.allows(defaultMacAuth, "claude-opus-5-6") {
		t.Fatalf("expected Mac/Win pinned auths rejected for Linux")
	}

	// 4. Request without X-Stainless-OS falls back only to "default" or unpinned
	noHeaderOpts := cliproxyexecutor.Options{Headers: make(http.Header)}
	noHeaderElig := authSelectionEligibilityForRequest(context.Background(), noHeaderOpts)
	if noHeaderElig.allows(macAuth, "claude-opus-5-6") || noHeaderElig.allows(winAuth, "claude-opus-5-6") {
		t.Fatalf("expected strictly pinned auths rejected when X-Stainless-OS missing")
	}
	if !noHeaderElig.allows(defaultMacAuth, "claude-opus-5-6") {
		t.Fatalf("expected MacOS,default allowed when X-Stainless-OS missing")
	}
	if !noHeaderElig.allows(unpinnedAuth, "claude-opus-5-6") {
		t.Fatalf("expected unpinned auth allowed when X-Stainless-OS missing")
	}

	// 5. Non-request catalog introspection (ctx=nil, Headers=nil) allows all auths
	catalogElig := authSelectionEligibilityForRequest(nil, cliproxyexecutor.Options{})
	if !catalogElig.allows(macAuth, "claude-opus-5-6") || !catalogElig.allows(winAuth, "claude-opus-5-6") {
		t.Fatalf("expected pinned auths visible during non-request catalog introspection")
	}
}
