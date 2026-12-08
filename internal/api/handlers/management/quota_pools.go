package management

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// GetQuotaPools returns the quota pool registry with the current reading of
// every window: used%, elapsed%, reset_at, source (header or counted),
// observed_at and stale. Pending bind reservations are included in used%.
func (h *Handler) GetQuotaPools(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	var snapshot coreauth.QuotaPoolsSnapshot = h.authManager.QuotaPools(c.Request.Context(), time.Now())
	c.JSON(http.StatusOK, snapshot)
}
