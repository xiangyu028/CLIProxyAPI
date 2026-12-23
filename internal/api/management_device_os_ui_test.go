package api

import (
	"bytes"
	"strings"
	"testing"
)

func TestInjectManagementDeviceOSUI(t *testing.T) {
	// Include UTF-8 chars whose bytes.ToLower byte length differs (U+0130 İ, U+212A K)
	raw := []byte("<!doctype html><html><head><style>/* İİİKKK */ body{color:#000}</style></head><body><div id=\"root\"></div></body></html>")
	injected := injectManagementDeviceOSUI(raw)
	s := string(injected)
	if !strings.Contains(s, managementDeviceOSMarker) {
		t.Fatalf("expected injected script marker")
	}
	styleEnd := strings.Index(s, "</style>")
	bodyStart := strings.Index(s, "<body>")
	scriptIdx := strings.Index(s, managementDeviceOSMarker)
	bodyEnd := strings.LastIndex(s, "</body>")
	if !(styleEnd < bodyStart && bodyStart < scriptIdx && scriptIdx < bodyEnd) {
		t.Fatalf("script must be inside <body> before </body>: styleEnd=%d bodyStart=%d scriptIdx=%d bodyEnd=%d", styleEnd, bodyStart, scriptIdx, bodyEnd)
	}

	// Idempotent on second call
	again := injectManagementDeviceOSUI(injected)
	if !bytes.Equal(injected, again) {
		t.Fatalf("injectManagementDeviceOSUI must be idempotent")
	}
}
