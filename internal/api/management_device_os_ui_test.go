package api

import (
	"bytes"
	"strings"
	"testing"
)

func TestInjectManagementDeviceOSUI(t *testing.T) {
	raw := []byte("<!doctype html><html><body><div id=\"root\"></div></body></html>")
	injected := injectManagementDeviceOSUI(raw)
	s := string(injected)
	if !strings.Contains(s, managementDeviceOSMarker) {
		t.Fatalf("expected injected script marker")
	}
	scriptIdx := strings.Index(s, managementDeviceOSMarker)
	bodyIdx := strings.LastIndex(s, "</body>")
	if scriptIdx < 0 || bodyIdx < 0 || scriptIdx > bodyIdx {
		t.Fatalf("script must be injected before </body>: scriptIdx=%d bodyIdx=%d", scriptIdx, bodyIdx)
	}

	// Idempotent on second call
	again := injectManagementDeviceOSUI(injected)
	if !bytes.Equal(injected, again) {
		t.Fatalf("injectManagementDeviceOSUI must be idempotent")
	}
}
