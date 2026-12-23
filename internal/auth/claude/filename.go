package claude

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// NormalizeDeviceOSValue canonicalizes a comma-separated device_os specification
// (e.g. "macos", "Windows", "MacOS,default"). Empty input returns "", nil.
func NormalizeDeviceOSValue(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	parts := strings.Split(raw, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		token := strings.ToLower(strings.TrimSpace(part))
		if token == "" {
			continue
		}
		var canonical string
		switch token {
		case "macos", "darwin", "osx", "mac", "mac os", "mac os x":
			canonical = "MacOS"
		case "windows", "win32", "win64", "win":
			canonical = "Windows"
		case "linux":
			canonical = "Linux"
		case "default", "*", "any":
			canonical = "default"
		default:
			return "", fmt.Errorf("unsupported device_os token %q (supported: MacOS, Windows, Linux, default)", part)
		}
		if _, dup := seen[canonical]; dup {
			continue
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}
	if len(out) == 0 {
		return "", nil
	}
	return strings.Join(out, ","), nil
}

// DeviceOSFileSlug returns the primary lowercase filename slug for a normalized
// device_os value (e.g. "MacOS,default" -> "macos").
func DeviceOSFileSlug(deviceOS string) string {
	for _, part := range strings.Split(deviceOS, ",") {
		switch strings.ToLower(strings.TrimSpace(part)) {
		case "macos", "darwin", "osx", "mac", "mac os", "mac os x":
			return "macos"
		case "windows", "win32", "win64", "win":
			return "windows"
		case "linux":
			return "linux"
		}
	}
	return ""
}

// CredentialFileName returns the filename used to persist Claude OAuth credentials.
// The organization hash is preferred to keep organizations with the same email
// distinct. The account hash is used when no organization is available, and the
// legacy email-based format remains the fallback.
func CredentialFileName(email, organizationUUID, accountUUID string) string {
	return CredentialFileNameForDeviceOS(email, organizationUUID, accountUUID, "")
}

// CredentialFileNameForDeviceOS returns the filename used to persist a Claude
// OAuth credential, scoping the filename by device OS slug when deviceOS is set
// so multiple device logins for the same Anthropic account coexist safely.
func CredentialFileNameForDeviceOS(email, organizationUUID, accountUUID, deviceOS string) string {
	email = strings.TrimSpace(email)
	slug := DeviceOSFileSlug(deviceOS)
	prefix := "claude"
	if slug != "" {
		prefix = "claude-" + slug
	}
	identity := strings.TrimSpace(organizationUUID)
	if identity == "" {
		identity = strings.TrimSpace(accountUUID)
	}
	if identity == "" {
		return fmt.Sprintf("%s-%s.json", prefix, email)
	}

	digest := sha256.Sum256([]byte(identity))
	identityHash := hex.EncodeToString(digest[:])[:8]
	return fmt.Sprintf("%s-%s-%s.json", prefix, identityHash, email)
}

// FindMatchingLegacyCredential locates a prior filename for the same Claude
// identity as target. In addition to the email-only legacy name, an
// account-hashed name can precede an organization-hashed target when an earlier
// login did not return organization identity.
func FindMatchingLegacyCredential(ctx context.Context, store coreauth.Store, target *coreauth.Auth) (*coreauth.Auth, error) {
	if store == nil || !isHashedCredentialTarget(target) {
		return nil, nil
	}
	// Device-pinned credentials intentionally coexist alongside other device
	// tokens for the same Anthropic account and must never migrate/delete them.
	if metadataString(target.Metadata, coreauth.AttributeDeviceOS) != "" {
		return nil, nil
	}

	records, errList := store.List(ctx)
	if errList != nil {
		if errors.Is(errList, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("list Claude credentials for legacy migration: %w", errList)
	}

	targetEmail := metadataString(target.Metadata, "email")
	targetOrganization := metadataString(target.Metadata, "organization_uuid")
	targetAccount := metadataString(target.Metadata, "account_uuid")
	legacyFileName := CredentialFileName(targetEmail, "", "")
	accountFileName := ""
	if targetOrganization != "" && targetAccount != "" {
		accountFileName = CredentialFileName(targetEmail, "", targetAccount)
	}

	for _, candidate := range records {
		if candidate == nil || !strings.EqualFold(strings.TrimSpace(candidate.Provider), "claude") {
			continue
		}
		candidateFileName := strings.TrimSpace(candidate.FileName)
		if candidateFileName == "" {
			candidateFileName = strings.TrimSpace(candidate.ID)
		}
		candidateBaseName := filepath.Base(candidateFileName)
		isEmailLegacy := strings.EqualFold(candidateBaseName, legacyFileName)
		isAccountPredecessor := accountFileName != "" && strings.EqualFold(candidateBaseName, accountFileName)
		if !isEmailLegacy && !isAccountPredecessor {
			continue
		}

		candidateOrganization := metadataString(candidate.Metadata, "organization_uuid")
		candidateAccount := metadataString(candidate.Metadata, "account_uuid")
		switch {
		case targetOrganization != "":
			if candidateOrganization != "" && strings.EqualFold(candidateOrganization, targetOrganization) {
				return candidate, nil
			}
			if candidateOrganization == "" && isAccountPredecessor && candidateAccount != "" && strings.EqualFold(candidateAccount, targetAccount) {
				return candidate, nil
			}
		case isEmailLegacy && candidateOrganization == "" && targetAccount != "":
			if candidateAccount != "" && strings.EqualFold(candidateAccount, targetAccount) {
				return candidate, nil
			}
		}
	}

	return nil, nil
}

func isHashedCredentialTarget(target *coreauth.Auth) bool {
	if target == nil || !strings.EqualFold(strings.TrimSpace(target.Provider), "claude") {
		return false
	}
	email := metadataString(target.Metadata, "email")
	organizationUUID := metadataString(target.Metadata, "organization_uuid")
	accountUUID := metadataString(target.Metadata, "account_uuid")
	if email == "" || (organizationUUID == "" && accountUUID == "") {
		return false
	}
	targetFileName := strings.TrimSpace(target.FileName)
	if targetFileName == "" {
		targetFileName = strings.TrimSpace(target.ID)
	}
	return strings.EqualFold(filepath.Base(targetFileName), CredentialFileName(email, organizationUUID, accountUUID))
}

func metadataString(metadata map[string]any, key string) string {
	value, _ := metadata[key].(string)
	return strings.TrimSpace(value)
}
