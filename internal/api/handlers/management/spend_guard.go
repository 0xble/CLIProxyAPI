package management

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// GetSpendGuard returns every guarded Codex API key's budget, metered spend and
// park state in dollars. It carries no key material.
func (h *Handler) GetSpendGuard(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"keys": h.authManager.SpendGuardSnapshot(c.Request.Context())})
}
