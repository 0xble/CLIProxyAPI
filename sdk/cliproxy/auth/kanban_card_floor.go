package auth

import (
	"context"
	"errors"
	"math"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	log "github.com/sirupsen/logrus"
	"gopkg.in/yaml.v3"
)

// KanbanCardHeader names the Hermes Kanban card a request works for. Like the
// request class it is a hop-local hint: CPA always consumes it and never
// forwards it upstream. Chats, their delegates and unrelated cron never send it.
const KanbanCardHeader = "X-Hermes-Kanban-Card"

type kanbanCardKey struct{}

// kanbanFloorPolicy is the Kanban-only Claude reserve. Hermes owns the values in
// kanban.launch_check of its config; CPA only reads them, so the launch check and
// this pre-send check can never disagree on a second editable copy.
type kanbanFloorPolicy struct {
	weekly      *big.Rat
	finalWeekly *big.Rat
	finalWindow time.Duration
	short       *big.Rat
	maxAge      time.Duration
	pools       map[string]struct{}
}

// Defaults match hermes_cli/kanban_launch_check.py DEFAULTS.
func defaultKanbanFloorPolicy() kanbanFloorPolicy {
	return kanbanFloorPolicy{
		weekly: big.NewRat(35, 100), finalWeekly: big.NewRat(10, 100), finalWindow: 24 * time.Hour,
		short: big.NewRat(30, 100), maxAge: 6 * time.Hour, pools: map[string]struct{}{"claude": {}},
	}
}

type kanbanFloorSource struct {
	mu      sync.Mutex
	path    string
	modTime time.Time
	size    int64
	policy  kanbanFloorPolicy
	err     error
	// pools is the reserve-pool membership last read successfully from path. A
	// later unreadable policy keeps excluding exactly those pools from card work.
	pools map[string]struct{}
}

var kanbanFloorCache kanbanFloorSource

func expandKanbanPolicyPath(path string) string {
	path = strings.TrimSpace(path)
	if path == "~" || strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(path, "~"))
		}
	}
	return path
}

// loadKanbanFloorPolicy reads Hermes's policy, re-reading only when the file
// changes. An unreadable or malformed policy is an error: card requests then
// fail closed on every reserve-pool credential rather than spend the reserve.
func loadKanbanFloorPolicy(path string) (kanbanFloorPolicy, error) {
	path = expandKanbanPolicyPath(path)
	c := &kanbanFloorCache
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.path != path {
		c.path, c.modTime, c.size, c.policy, c.err, c.pools = path, time.Time{}, 0, kanbanFloorPolicy{}, nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		c.modTime, c.size, c.err = time.Time{}, 0, err
		return c.failedPolicy(), err
	}
	if c.modTime.Equal(info.ModTime()) && c.size == info.Size() && (c.err != nil || c.policy.pools != nil) {
		if c.err != nil {
			return c.failedPolicy(), c.err
		}
		return c.policy, nil
	}
	c.modTime, c.size = info.ModTime(), info.Size()
	c.policy, c.err = parseKanbanFloorPolicy(path)
	if c.err != nil {
		log.WithError(c.err).Warn("kanban card floor: Hermes policy unreadable, card requests excluded from reserve pools")
		return c.failedPolicy(), c.err
	}
	c.pools = c.policy.pools
	return c.policy, nil
}

// failedPolicy carries only the pool membership an unreadable policy still
// excludes: the last pools read from this path, else the default Claude pool.
func (c *kanbanFloorSource) failedPolicy() kanbanFloorPolicy {
	if c.pools != nil {
		return kanbanFloorPolicy{pools: c.pools}
	}
	return kanbanFloorPolicy{pools: defaultKanbanFloorPolicy().pools}
}

func parseKanbanFloorPolicy(path string) (kanbanFloorPolicy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return kanbanFloorPolicy{}, err
	}
	var doc struct {
		Kanban struct {
			LaunchCheck map[string]any `yaml:"launch_check"`
		} `yaml:"kanban"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return kanbanFloorPolicy{}, err
	}
	policy := defaultKanbanFloorPolicy()
	raw := doc.Kanban.LaunchCheck
	percent := func(key string, into **big.Rat) error {
		value, ok := raw[key]
		if !ok || value == nil {
			return nil
		}
		r, ok := new(big.Rat).SetString(strings.TrimSpace(toString(value)))
		if !ok || r.Sign() < 0 || r.Cmp(big.NewRat(100, 1)) > 0 {
			return &Error{Code: "kanban_floor_policy", Message: "kanban.launch_check." + key + " must be a percent between 0 and 100"}
		}
		*into = r.Quo(r, big.NewRat(100, 1))
		return nil
	}
	hours := func(key string, into *time.Duration) error {
		value, ok := raw[key]
		if !ok || value == nil {
			return nil
		}
		h, errParse := strconv.ParseFloat(strings.TrimSpace(toString(value)), 64)
		if errParse != nil || math.IsNaN(h) || math.IsInf(h, 0) || h < 0 || h > 24*365 {
			return &Error{Code: "kanban_floor_policy", Message: "kanban.launch_check." + key + " must be a non-negative number of hours"}
		}
		*into = time.Duration(h * float64(time.Hour))
		return nil
	}
	for _, step := range []error{
		percent("reserve_percent", &policy.weekly),
		percent("final_reserve_percent", &policy.finalWeekly),
		percent("five_hour_reserve_percent", &policy.short),
		hours("final_window_hours", &policy.finalWindow),
		hours("max_reading_age_hours", &policy.maxAge),
	} {
		if step != nil {
			return kanbanFloorPolicy{}, step
		}
	}
	if value, ok := raw["reserve_pools"]; ok && value != nil {
		list, isList := value.([]any)
		if !isList {
			return kanbanFloorPolicy{}, &Error{Code: "kanban_floor_policy", Message: "kanban.launch_check.reserve_pools must be a list"}
		}
		policy.pools = make(map[string]struct{}, len(list))
		for _, pool := range list {
			name, isString := pool.(string)
			name = strings.ToLower(strings.TrimSpace(name))
			if !isString || name == "" {
				return kanbanFloorPolicy{}, &Error{Code: "kanban_floor_policy", Message: "kanban.launch_check.reserve_pools entries must be nonempty pool names"}
			}
			policy.pools[name] = struct{}{}
		}
	}
	return policy, nil
}

func toString(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case int:
		return strconv.Itoa(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		return ""
	}
}

// ConsumeKanbanCardHeader strips the card header from handler-owned headers and
// carries its single trimmed value. Duplicate or empty values still mark the
// request as card work: an ambiguous card is never treated as a chat.
func ConsumeKanbanCardHeader(ctx context.Context, headers http.Header) context.Context {
	card, found := consumeKanbanCardHeader(headers)
	if !found {
		return ctx
	}
	return context.WithValue(ctx, kanbanCardKey{}, card)
}

func consumeKanbanCardHeader(headers http.Header) (string, bool) {
	var values []string
	found := false
	for key, entries := range headers {
		if strings.EqualFold(key, KanbanCardHeader) {
			values = append(values, entries...)
			delete(headers, key)
			found = true
		}
	}
	if !found {
		return "", false
	}
	if len(values) == 1 && strings.TrimSpace(values[0]) != "" {
		return strings.TrimSpace(values[0]), true
	}
	return "ambiguous", true
}

func hasKanbanCardHeader(headers http.Header) bool {
	for key := range headers {
		if strings.EqualFold(key, KanbanCardHeader) {
			return true
		}
	}
	return false
}

func kanbanCardFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	card, _ := ctx.Value(kanbanCardKey{}).(string)
	return card
}

// kanbanFloorGate is resolved once per request: nil when the request is not card
// work or the floor is off.
type kanbanFloorGate struct {
	card   string
	policy kanbanFloorPolicy
	err    error
}

func kanbanFloorGateFor(ctx context.Context, cfg *internalconfig.Config) *kanbanFloorGate {
	card := kanbanCardFromContext(ctx)
	if card == "" || cfg == nil || !cfg.Routing.KanbanCardFloor.Enabled {
		return nil
	}
	policy, err := loadKanbanFloorPolicy(cfg.Routing.KanbanCardFloor.PolicyFile)
	return &kanbanFloorGate{card: card, policy: policy, err: err}
}

// blocks reports whether the card floor keeps this credential from the request.
// Credentials outside the reserve pools are unaffected. A reserve-pool credential
// needs a fresh reading of both the weekly and the 5-hour window, each with a
// reset ahead, and must keep both floors afterwards. Comparison is exact on the
// header's decimal text, so 0.65 used meets a 35% floor and 0.65004 does not.
func (g *kanbanFloorGate) blocks(auth *Auth, model string, now time.Time) (bool, string) {
	if g == nil || auth == nil {
		return false, ""
	}
	if _, ok := g.policy.pools[strings.ToLower(strings.TrimSpace(auth.Provider))]; !ok {
		return false, ""
	}
	if g.err != nil {
		return true, "policy_unreadable"
	}
	// Claude's unified windows are per account, and every response updates the
	// credential-wide reading, so the newest reading decides whichever model it came from.
	quota := auth.Quota
	if state := existingModelState(auth, model); state != nil && len(state.Quota.Signals) > 0 &&
		state.Quota.ObservedAt.After(quota.ObservedAt) {
		quota = state.Quota
	}
	if quota.ObservedAt.IsZero() || quota.ObservedAt.After(now) ||
		(g.policy.maxAge > 0 && now.Sub(quota.ObservedAt) > g.policy.maxAge) {
		return true, "reading_stale"
	}
	weekUsed, weekReset, okWeek := kanbanWindow(quota.Signals, "7d", now)
	shortUsed, _, okShort := kanbanWindow(quota.Signals, "5h", now)
	if !okWeek || !okShort {
		return true, "reading_missing"
	}
	weekFloor := g.policy.weekly
	if weekReset.Sub(now) <= g.policy.finalWindow {
		weekFloor = g.policy.finalWeekly
	}
	one := big.NewRat(1, 1)
	if new(big.Rat).Sub(one, weekUsed).Cmp(weekFloor) < 0 {
		return true, "below_weekly_floor"
	}
	if new(big.Rat).Sub(one, shortUsed).Cmp(g.policy.short) < 0 {
		return true, "below_five_hour_floor"
	}
	return false, ""
}

// kanbanWindow returns the used fraction and reset of one Claude unified window.
// A used fraction outside [0, 1] or a reset not ahead is not a reading.
func kanbanWindow(signals map[string]string, window string, now time.Time) (*big.Rat, time.Time, bool) {
	var usedRaw, resetRaw string
	for key, value := range signals {
		switch strings.ToLower(key) {
		case "anthropic-ratelimit-unified-" + window + "-utilization":
			usedRaw = value
		case "anthropic-ratelimit-unified-" + window + "-reset":
			resetRaw = value
		}
	}
	used, ok := new(big.Rat).SetString(strings.TrimSpace(usedRaw))
	if !ok || used.Sign() < 0 || used.Cmp(big.NewRat(1, 1)) > 0 {
		return nil, time.Time{}, false
	}
	reset, ok := parseQuotaUnix(resetRaw)
	if !ok || reset.Year() > 9999 || !reset.After(now) {
		return nil, time.Time{}, false
	}
	return used, reset, true
}

// kanbanFloorGateForRequest returns the gate resolved for this request when it
// entered execution, so every pick, retry and Home redispatch judges one policy.
func (m *Manager) kanbanFloorGateForRequest(ctx context.Context) *kanbanFloorGate {
	if ctx != nil {
		if request, _ := ctx.Value(trafficRequestKey{}).(*trafficRequest); request != nil {
			return request.kanbanFloor
		}
	}
	if m == nil {
		return nil
	}
	return kanbanFloorGateFor(ctx, m.runtimeConfigSnapshot())
}

// isHomeNoCandidateError reports a Home answer that no credential is left for the
// request. Dispatch, payload and transport failures keep their own diagnostics.
func isHomeNoCandidateError(err error) bool {
	var authErr *Error
	if !errors.As(err, &authErr) || authErr == nil {
		return false
	}
	return authErr.Code == "auth_not_found" || authErr.Code == "auth_unavailable"
}

// kanbanFloorDeferError is the typed pre-send defer Hermes checkpoints on. The
// Kanban worker releases its slot and resumes on fresh eligibility, a reset or a shift.
func kanbanFloorDeferError(gate *kanbanFloorGate, model string) error {
	log.WithFields(log.Fields{"card": gate.card, "model": model}).Info("kanban card floor: request deferred before send")
	return &quotaDeferredError{code: "quota_floor", retryAfter: 5 * time.Minute}
}

// kanbanFloorDefer turns a failed pick into the typed defer only when the floor
// is what removed a candidate this request could otherwise have used: same pin,
// providers, route model, untried set, every other eligibility rule, and no
// cooldown. Any other failure, including a scheduler rejection or cancellation,
// keeps its own error.
func (m *Manager) kanbanFloorDefer(ctx context.Context, providers []string, model string, opts cliproxyexecutor.Options, tried map[string]struct{}, errPick error) error {
	if errPick == nil || m == nil || isRequestStopError(errPick) || isSchedulerRejectError(errPick) || (ctx != nil && ctx.Err() != nil) {
		return errPick
	}
	gate := m.kanbanFloorGateForRequest(ctx)
	if gate == nil {
		return errPick
	}
	providerSet := make(map[string]struct{}, len(providers))
	for _, provider := range normalizeProviderKeys(providers) {
		providerSet[provider] = struct{}{}
	}
	eligibility := authSelectionEligibilityForRequest(ctx, opts)
	eligibility.kanbanFloor = nil
	pinnedAuthID := pinnedAuthIDFromMetadata(opts.Metadata)
	registryRef := registry.GetGlobalRegistry()
	now := time.Now()
	floored := false
	m.mu.RLock()
	for _, auth := range m.auths {
		if isAuthDisabled(auth) || (pinnedAuthID != "" && auth.ID != pinnedAuthID) {
			continue
		}
		if _, attempted := tried[auth.ID]; attempted {
			continue
		}
		if _, ok := providerSet[canonicalSchedulingProvider(executorKeyFromAuth(auth))]; !ok {
			continue
		}
		if !eligibility.allows(auth, model) || (model != "" && !m.authSupportsRouteModel(registryRef, auth, model)) {
			continue
		}
		selectionModel := m.selectionModelForAuth(auth, model)
		if blocked, _, _ := isAuthBlockedForModelForRequest(ctx, auth, selectionModel, now, opts.Headers); blocked {
			continue
		}
		if blocked, _ := gate.blocks(auth, selectionModel, now); blocked {
			floored = true
			break
		}
	}
	m.mu.RUnlock()
	if !floored {
		return errPick
	}
	return kanbanFloorDeferError(gate, model)
}

// kanbanFloorBlocksSelected judges an account Home selected, against the
// locally registered copy that holds its passive quota reading.
func (m *Manager) kanbanFloorBlocksSelected(gate *kanbanFloorGate, auth *Auth, model string) bool {
	if gate == nil || auth == nil {
		return false
	}
	if local, ok := m.GetByID(strings.TrimSpace(auth.ID)); ok {
		auth = local
	}
	blocked, _ := gate.blocks(auth, m.selectionModelForAuth(auth, model), time.Now())
	return blocked
}
