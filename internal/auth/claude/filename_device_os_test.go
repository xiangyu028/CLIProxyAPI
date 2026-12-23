package claude

import (
	"context"
	"strings"
	"testing"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestNormalizeDeviceOSValue(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"  ", "", false},
		{"macos", "MacOS", false},
		{"darwin", "MacOS", false},
		{"Windows", "Windows", false},
		{"win32", "Windows", false},
		{"linux", "Linux", false},
		{"MacOS, default, mac", "MacOS,default", false},
		{"freebsd", "", true},
	}
	for _, tc := range tests {
		got, err := NormalizeDeviceOSValue(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("NormalizeDeviceOSValue(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
		}
		if got != tc.want {
			t.Fatalf("NormalizeDeviceOSValue(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCredentialFileNameForDeviceOSDistinct(t *testing.T) {
	email := "user@example.com"
	org := "org-123"
	acct := "acct-456"

	base := CredentialFileName(email, org, acct)
	mac := CredentialFileNameForDeviceOS(email, org, acct, "MacOS")
	win := CredentialFileNameForDeviceOS(email, org, acct, "Windows")
	macDef := CredentialFileNameForDeviceOS(email, org, acct, "MacOS,default")

	if !strings.HasPrefix(mac, "claude-macos-") || !strings.HasSuffix(mac, "-user@example.com.json") {
		t.Fatalf("unexpected mac filename: %q", mac)
	}
	if !strings.HasPrefix(win, "claude-windows-") || !strings.HasSuffix(win, "-user@example.com.json") {
		t.Fatalf("unexpected win filename: %q", win)
	}
	if mac != macDef {
		t.Fatalf("MacOS,default should share macos filename slug: mac=%q macDef=%q", mac, macDef)
	}
	if mac == win || mac == base || win == base {
		t.Fatalf("filenames must be distinct: base=%q mac=%q win=%q", base, mac, win)
	}
}

type stubClaudeAuthStore struct {
	records []*coreauth.Auth
}

func (s *stubClaudeAuthStore) List(context.Context) ([]*coreauth.Auth, error) { return s.records, nil }
func (s *stubClaudeAuthStore) Save(context.Context, *coreauth.Auth) (string, error) {
	return "", nil
}
func (s *stubClaudeAuthStore) Delete(context.Context, string) error { return nil }

func TestFindMatchingLegacyCredentialSkipsDevicePinned(t *testing.T) {
	legacy := &coreauth.Auth{
		ID:       "claude-user@example.com.json",
		Provider: "claude",
		FileName: "claude-user@example.com.json",
		Metadata: map[string]any{
			"email":             "user@example.com",
			"organization_uuid": "org-123",
			"account_uuid":      "acct-456",
		},
	}
	store := &stubClaudeAuthStore{records: []*coreauth.Auth{legacy}}

	macTarget := &coreauth.Auth{
		ID:       CredentialFileNameForDeviceOS("user@example.com", "org-123", "acct-456", "MacOS"),
		Provider: "claude",
		FileName: CredentialFileNameForDeviceOS("user@example.com", "org-123", "acct-456", "MacOS"),
		Metadata: map[string]any{
			"email":             "user@example.com",
			"organization_uuid": "org-123",
			"account_uuid":      "acct-456",
			"device_os":         "MacOS",
		},
	}
	got, err := FindMatchingLegacyCredential(context.Background(), store, macTarget)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Fatalf("device-pinned credential must not match legacy deletion target, got %+v", got)
	}
}
