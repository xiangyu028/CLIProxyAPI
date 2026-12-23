package auth

import (
	"context"
	"net/http"
	"strings"
	"time"
)

const (
	// AttributeSharedAccount / AttributeQuotaGroup optionally group multiple
	// OAuth credential files (e.g. a Mac OAuth token and a Windows OAuth token
	// signed into the same Anthropic account) so quota cooldowns and rate-limit
	// headers are tracked as one logical account.
	AttributeSharedAccount = "shared_account"
	AttributeQuotaGroup    = "quota_group"
)

func sharedAccountIdentityKey(a *Auth) string {
	if a == nil {
		return ""
	}
	provider := strings.ToLower(strings.TrimSpace(a.Provider))
	for _, key := range []string{AttributeSharedAccount, "shared-account", AttributeQuotaGroup, "quota-group"} {
		if v := authAttribute(a, key); v != "" {
			return "group:" + provider + ":" + strings.ToLower(strings.TrimSpace(v))
		}
		if v := authMetadataString(a, key); v != "" {
			return "group:" + provider + ":" + strings.ToLower(strings.TrimSpace(v))
		}
	}
	if provider != "claude" {
		return ""
	}
	org := firstNonEmptyAuthField(a, "organization_uuid")
	acct := firstNonEmptyAuthField(a, "account_uuid")
	email := strings.ToLower(firstNonEmptyAuthField(a, "email"))
	switch {
	case org != "" && acct != "":
		return "claude:org:" + strings.ToLower(org) + ":acct:" + strings.ToLower(acct)
	case org != "":
		return "claude:org:" + strings.ToLower(org)
	case acct != "":
		return "claude:acct:" + strings.ToLower(acct)
	case email != "":
		return "claude:email:" + email
	default:
		return ""
	}
}

func firstNonEmptyAuthField(a *Auth, key string) string {
	if v := authMetadataString(a, key); v != "" {
		return v
	}
	return authAttribute(a, key)
}

func isSharedAccountQuotaFailure(result Result) bool {
	if result.Success || result.Error == nil {
		return false
	}
	if result.Error.HTTPStatus == http.StatusTooManyRequests {
		return true
	}
	return isQuotaCooldownResultError(result.Error)
}

func hasClaudeUnifiedRateLimitHeaders(headers http.Header) bool {
	for k := range headers {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(k)), "anthropic-ratelimit-unified-") {
			return true
		}
	}
	return false
}

func authHasAnyQuotaBlock(a *Auth, modelKey string, now time.Time) bool {
	if a == nil {
		return false
	}
	if a.Quota.Exceeded || a.Quota.NextRecoverAt.After(now) || a.credentialRetryAfter.After(now) {
		return true
	}
	if modelKey != "" {
		if st := a.ModelStates[modelKey]; st != nil && (st.Quota.Exceeded || st.Quota.NextRecoverAt.After(now)) {
			return true
		}
	}
	for _, st := range a.ModelStates {
		if st != nil && (st.Quota.Exceeded || st.Quota.NextRecoverAt.After(now)) {
			return true
		}
	}
	return false
}

type sharedAccountSibling struct {
	id                string
	provider          string
	credentialVersion uint64
	registrationEpoch uint64
	hasQuotaBlock     bool
}

// syncSharedAccountResult propagates shared-account quota cooldowns (429 /
// quota exhaustion), quota recovery, and unified rate-limit header snapshots
// across sibling OAuth credentials belonging to the same underlying account
// (e.g. a Mac and a Windows OAuth login for the same Anthropic subscription).
// Token-specific errors such as 401/403 are intentionally never propagated.
func (m *Manager) syncSharedAccountResult(ctx context.Context, source *Auth, result Result, responseHeaders http.Header) {
	if m == nil || source == nil || result.skipSharedAccountSync {
		return
	}
	isQuotaFailure := isSharedAccountQuotaFailure(result)
	hasUnifiedHeaders := hasClaudeUnifiedRateLimitHeaders(responseHeaders)
	if !result.Success && !isQuotaFailure {
		return
	}
	identity := sharedAccountIdentityKey(source)
	if identity == "" {
		return
	}

	modelKey := canonicalModelKey(result.Model)
	now := time.Now()
	var siblings []sharedAccountSibling

	m.mu.RLock()
	for _, candidate := range m.auths {
		if candidate == nil || candidate.ID == source.ID || candidate.Disabled {
			continue
		}
		if sharedAccountIdentityKey(candidate) != identity {
			continue
		}
		siblings = append(siblings, sharedAccountSibling{
			id:                candidate.ID,
			provider:          candidate.Provider,
			credentialVersion: candidate.CredentialVersion,
			registrationEpoch: candidate.RegistrationEpoch,
			hasQuotaBlock:     authHasAnyQuotaBlock(candidate, modelKey, now),
		})
	}
	m.mu.RUnlock()

	if len(siblings) == 0 {
		return
	}

	for _, sib := range siblings {
		if result.Success && !hasUnifiedHeaders && !sib.hasQuotaBlock {
			continue
		}
		sibResult := Result{
			AuthID:                sib.id,
			Provider:              sib.provider,
			Model:                 result.Model,
			RouteModel:            result.RouteModel,
			Success:               result.Success,
			CompletedResponse:     result.CompletedResponse,
			OperatorVerify:        result.OperatorVerify || (result.Success && sib.hasQuotaBlock),
			RetryAfter:            result.RetryAfter,
			CredentialScope:       result.CredentialScope,
			Error:                 result.Error,
			Options:               result.Options,
			SkipQuotaObservation:  result.SkipQuotaObservation,
			CredentialVersion:     sib.credentialVersion,
			RegistrationEpoch:     sib.registrationEpoch,
			stateOnly:             true,
			skipSharedAccountSync: true,
		}
		_ = m.markResult(ctx, sibResult)
	}
}
