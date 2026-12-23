package auth

import (
	"context"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

const (
	// AttributeDeviceOS pins a credential to one or more normalized client OS
	// values from the X-Stainless-OS request header (e.g. "MacOS", "Windows",
	// or "MacOS,default" to also serve requests without X-Stainless-OS).
	AttributeDeviceOS = "device_os"
)

func normalizeDeviceOS(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return ""
	case "macos", "darwin", "osx", "mac", "mac os", "mac os x":
		return "macos"
	case "windows", "win32", "win64", "win":
		return "windows"
	case "linux":
		return "linux"
	case "default", "*", "any":
		return "default"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func clientDeviceOSFromRequest(ctx context.Context, opts cliproxyexecutor.Options) (clientOS string, hasRequest bool) {
	if opts.Headers != nil {
		hasRequest = true
		if v := headerValueFromHTTPHeader(opts.Headers, "X-Stainless-OS"); v != "" {
			return normalizeDeviceOS(v), true
		}
	}
	if ctx != nil {
		var ginCtx *gin.Context
		if gc, ok := ctx.Value("gin").(*gin.Context); ok && gc != nil && gc.Request != nil {
			ginCtx = gc
		} else if gc, ok := ctx.(*gin.Context); ok && gc != nil && gc.Request != nil {
			ginCtx = gc
		}
		if ginCtx != nil {
			hasRequest = true
			if v := headerValueFromHTTPHeader(ginCtx.Request.Header, "X-Stainless-OS"); v != "" {
				return normalizeDeviceOS(v), true
			}
		}
	}
	return "", hasRequest
}

func authDeviceOSRaw(a *Auth) string {
	if a == nil {
		return ""
	}
	for _, key := range []string{AttributeDeviceOS, "device-os"} {
		if v := authAttribute(a, key); v != "" {
			return v
		}
		if v := authMetadataString(a, key); v != "" {
			return v
		}
	}
	return ""
}

func authDeviceOSMatches(a *Auth, clientOS string, hasRequest bool) bool {
	raw := authDeviceOSRaw(a)
	if raw == "" || !hasRequest {
		return true
	}
	for _, part := range strings.Split(raw, ",") {
		token := normalizeDeviceOS(part)
		if token == "" {
			continue
		}
		if clientOS != "" {
			if token == clientOS {
				return true
			}
		} else if token == "default" {
			return true
		}
	}
	return false
}

// WithRequestHeaders attaches synthetic HTTP headers to opts for callers/tests.
func withClientDeviceOSHeader(headers http.Header, osName string) http.Header {
	if headers == nil {
		headers = make(http.Header)
	}
	headers.Set("X-Stainless-OS", osName)
	return headers
}
