package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
	"golang.org/x/net/context"
)

// A websocket connection rebuilds each turn's context from c.Request after the
// first turn consumed the header; every later turn and retry must stay card work.
func TestKanbanCardSurvivesLaterExecutionsOnOneConnection(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ginCtx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ginCtx.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
	ginCtx.Request.Header.Set(coreauth.KanbanCardHeader, "t_card")
	handler := &BaseAPIHandler{Cfg: &config.SDKConfig{}}
	for turn := 0; turn < 3; turn++ {
		ctx, cancel := handler.GetContextWithCancel(nil, ginCtx, context.Background())
		if got := coreauth.KanbanCardFromContext(ctx); got != "t_card" {
			t.Fatalf("turn %d card = %q", turn, got)
		}
		if ginCtx.Request.Header.Get(coreauth.KanbanCardHeader) != "" {
			t.Fatalf("turn %d restored the outbound header", turn)
		}
		cancel()
	}
	// A different connection without the header is not card work.
	other, _ := gin.CreateTestContext(httptest.NewRecorder())
	other.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
	ctx, cancel := handler.GetContextWithCancel(nil, other, context.Background())
	defer cancel()
	if got := coreauth.KanbanCardFromContext(ctx); got != "" {
		t.Fatalf("chat connection carried card %q", got)
	}
}
