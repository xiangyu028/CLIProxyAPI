package management

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
)

// SetOAuthSessionDeviceOS updates the device_os bound to a pending OAuth session.
func SetOAuthSessionDeviceOS(state, deviceOS string) bool {
	return oauthSessions.SetDeviceOS(state, deviceOS)
}

// GetOAuthSessionDeviceOS reads the current device_os bound to an OAuth session.
func GetOAuthSessionDeviceOS(state string) string {
	return oauthSessions.GetDeviceOS(state)
}

func (s *oauthSessionStore) SetDeviceOS(state, deviceOS string) bool {
	state = strings.TrimSpace(state)
	if state == "" {
		return false
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeExpiredLocked(now)
	session, ok := s.sessions[state]
	if !ok || session.Completed || session.Committing {
		return false
	}
	session.DeviceOS = strings.TrimSpace(deviceOS)
	s.sessions[state] = session
	return true
}

func (s *oauthSessionStore) GetDeviceOS(state string) string {
	state = strings.TrimSpace(state)
	if state == "" {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	session, ok := s.sessions[state]
	if !ok {
		return ""
	}
	return strings.TrimSpace(session.DeviceOS)
}

// UpdateOAuthSessionDeviceOS updates the device_os pinned to an active pending
// Anthropic OAuth session (so the Web Panel modal can switch device selection
// even after the OAuth URL has already been generated).
func (h *Handler) UpdateOAuthSessionDeviceOS(c *gin.Context) {
	var req struct {
		State    string `json:"state"`
		DeviceOS string `json:"device_os"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	state := strings.TrimSpace(req.State)
	if state == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "state is required"})
		return
	}
	normalized, errNorm := claude.NormalizeDeviceOSValue(req.DeviceOS)
	if errNorm != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errNorm.Error()})
		return
	}
	if !SetOAuthSessionDeviceOS(state, normalized) {
		c.JSON(http.StatusNotFound, gin.H{"error": "pending oauth session not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"status":    "ok",
		"state":     state,
		"device_os": normalized,
	})
}
