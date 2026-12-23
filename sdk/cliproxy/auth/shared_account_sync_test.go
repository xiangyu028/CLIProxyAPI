package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	internallogging "github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type sharedAccountStubExecutor struct{ id string }

func (e sharedAccountStubExecutor) Identifier() string { return e.id }
func (e sharedAccountStubExecutor) Execute(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}
func (e sharedAccountStubExecutor) ExecuteStream(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	return nil, nil
}
func (e sharedAccountStubExecutor) Refresh(context.Context, *Auth) (*Auth, error) { return nil, nil }
func (e sharedAccountStubExecutor) CountTokens(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}
func (e sharedAccountStubExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	return nil, nil
}

func TestSharedAccountQuotaCooldownPropagatesAcrossDeviceTokens(t *testing.T) {
	mgr := NewManager(nil, &RoundRobinSelector{}, nil)
	mgr.RegisterExecutor(sharedAccountStubExecutor{id: "claude"})
	ctx := context.Background()

	macAuth := &Auth{
		ID:       "claude-mac.json",
		Provider: "claude",
		Metadata: map[string]any{
			"email":             "user@example.com",
			"account_uuid":      "acct-111",
			"organization_uuid": "org-222",
			"device_os":         "MacOS",
		},
	}
	winAuth := &Auth{
		ID:       "claude-win.json",
		Provider: "claude",
		Metadata: map[string]any{
			"email":             "user@example.com",
			"account_uuid":      "acct-111",
			"organization_uuid": "org-222",
			"device_os":         "Windows",
		},
	}
	otherAuth := &Auth{
		ID:       "claude-other.json",
		Provider: "claude",
		Metadata: map[string]any{
			"email":             "other@example.com",
			"account_uuid":      "acct-999",
			"organization_uuid": "org-999",
			"device_os":         "Windows",
		},
	}

	if _, err := mgr.Register(ctx, macAuth); err != nil {
		t.Fatalf("register mac: %v", err)
	}
	if _, err := mgr.Register(ctx, winAuth); err != nil {
		t.Fatalf("register win: %v", err)
	}
	if _, err := mgr.Register(ctx, otherAuth); err != nil {
		t.Fatalf("register other: %v", err)
	}
	reg := registry.GetGlobalRegistry()
	for _, a := range []*Auth{macAuth, winAuth, otherAuth} {
		id := a.ID
		reg.RegisterClient(id, "claude", []*registry.ModelInfo{{ID: "claude-opus-5-6"}})
		t.Cleanup(func() { reg.UnregisterClient(id) })
	}

	retry := 2 * time.Minute
	mgr.MarkResult(ctx, Result{
		AuthID:          macAuth.ID,
		Provider:        "claude",
		Model:           "claude-opus-5-6",
		Success:         false,
		CredentialScope: true,
		RetryAfter:      &retry,
		Error: &Error{
			HTTPStatus: http.StatusTooManyRequests,
			Code:       "rate_limit_error",
			Message:    "rate limited",
		},
	})

	// Same-account Windows token must be cooled down automatically without extra 429
	gotWin, ok := mgr.GetByID(winAuth.ID)
	if !ok {
		t.Fatalf("winAuth missing")
	}
	if !gotWin.Quota.Exceeded && !gotWin.NextRetryAfter.After(time.Now()) {
		t.Fatalf("expected winAuth to inherit 429 cooldown, got Quota=%+v NextRetryAfter=%v", gotWin.Quota, gotWin.NextRetryAfter)
	}
	if gotWin.Failed != 0 {
		t.Fatalf("stateOnly sync must not increment sibling Failed counter, got %d", gotWin.Failed)
	}

	// Unrelated account must remain unaffected
	gotOther, ok := mgr.GetByID(otherAuth.ID)
	if !ok {
		t.Fatalf("otherAuth missing")
	}
	if gotOther.Quota.Exceeded || gotOther.NextRetryAfter.After(time.Now()) {
		t.Fatalf("unrelated account should not be cooled down, got Quota=%+v NextRetryAfter=%v", gotOther.Quota, gotOther.NextRetryAfter)
	}

	// Pick for Windows must skip cooled-down winAuth and pick unrelated otherAuth
	winOpts := cliproxyexecutor.Options{Headers: withClientDeviceOSHeader(nil, "Windows")}
	picked, _, err := mgr.pickNext(ctx, "claude", "claude-opus-5-6", winOpts, nil)
	if err != nil {
		t.Fatalf("pickNext Windows: %v", err)
	}
	if picked.ID != otherAuth.ID {
		t.Fatalf("expected Windows request to skip cooled-down shared account %q and pick %q, got %q", winAuth.ID, otherAuth.ID, picked.ID)
	}

	// When macAuth succeeds (quota recovered), winAuth's quota block must also clear
	headers := http.Header{}
	headers.Set("anthropic-ratelimit-unified-status", "allowed")
	headers.Set("anthropic-ratelimit-unified-5h-utilization", "0.12")
	recCtx := internallogging.WithResponseHeadersHolder(ctx)
	internallogging.SetResponseHeaders(recCtx, headers)
	mgr.MarkResult(recCtx, Result{
		AuthID:            macAuth.ID,
		Provider:          "claude",
		Model:             "claude-opus-5-6",
		Success:           true,
		CompletedResponse: true,
		OperatorVerify:    true,
	})

	gotWinAfter, _ := mgr.GetByID(winAuth.ID)
	if gotWinAfter.Quota.Exceeded || gotWinAfter.NextRetryAfter.After(time.Now()) {
		t.Fatalf("expected winAuth cooldown to clear after macAuth recovery, got Quota=%+v NextRetryAfter=%v", gotWinAfter.Quota, gotWinAfter.NextRetryAfter)
	}
	if gotWinAfter.Success != 0 {
		t.Fatalf("stateOnly recovery must not increment sibling Success counter, got %d", gotWinAfter.Success)
	}
}

func TestSharedAccountAuthError401DoesNotPropagate(t *testing.T) {
	mgr := NewManager(nil, &RoundRobinSelector{}, nil)
	ctx := context.Background()

	macAuth := &Auth{
		ID:       "claude-mac.json",
		Provider: "claude",
		Metadata: map[string]any{
			"email":     "user@example.com",
			"device_os": "MacOS",
		},
	}
	winAuth := &Auth{
		ID:       "claude-win.json",
		Provider: "claude",
		Metadata: map[string]any{
			"email":     "user@example.com",
			"device_os": "Windows",
		},
	}
	_, _ = mgr.Register(ctx, macAuth)
	_, _ = mgr.Register(ctx, winAuth)

	mgr.MarkResult(ctx, Result{
		AuthID:   macAuth.ID,
		Provider: "claude",
		Model:    "claude-opus-5-6",
		Success:  false,
		Error: &Error{
			HTTPStatus: http.StatusUnauthorized,
			Code:       "authentication_error",
			Message:    "invalid token",
		},
	})

	gotWin, _ := mgr.GetByID(winAuth.ID)
	if gotWin.Unavailable || gotWin.NextRetryAfter.After(time.Now()) {
		t.Fatalf("401 on macAuth must NOT affect sibling winAuth's independent token, got Unavailable=%v NextRetryAfter=%v", gotWin.Unavailable, gotWin.NextRetryAfter)
	}
}
