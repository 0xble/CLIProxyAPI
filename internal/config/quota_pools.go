package config

import (
	"fmt"
	"strings"
	"time"
)

// Quota pool window kinds. A 5h or weekly window repeats on a fixed grid
// anchored at its reset rule. A monthly window starts at the anchor's UTC day
// and time in successive months, so its anchor day is at most 28.
const (
	QuotaPoolWindow5h      = "5h"
	QuotaPoolWindowWeekly  = "weekly"
	QuotaPoolWindowMonthly = "monthly"

	// QuotaPoolUnitRequests counts one completed generation response.
	QuotaPoolUnitRequests = "requests"
	// QuotaPoolUnitTokens counts the total tokens of each completed generation response.
	QuotaPoolUnitTokens = "tokens"
)

// QuotaPoolConfig registers the quota windows of one provider that emits no
// quota headers. CPA counts each account's own responses against the windows,
// so a bind can score the provider like it scores a header provider.
type QuotaPoolConfig struct {
	Name     string `yaml:"name" json:"name"`
	Provider string `yaml:"provider" json:"provider"`
	// PaceBoost lets the pacer send faster while the account is behind pace.
	// It defaults to true.
	PaceBoost *bool                   `yaml:"pace_boost,omitempty" json:"pace_boost,omitempty"`
	Windows   []QuotaPoolWindowConfig `yaml:"windows" json:"windows"`
}

// PaceBoostEnabled reports the effective pace boost of the pool.
func (p QuotaPoolConfig) PaceBoostEnabled() bool { return p.PaceBoost == nil || *p.PaceBoost }

// QuotaPoolWindowConfig is one published limit of a pool.
type QuotaPoolWindowConfig struct {
	Kind string `yaml:"kind" json:"kind"`
	// Limit is the published limit per window in Unit.
	Limit     int64  `yaml:"limit" json:"limit"`
	Unit      string `yaml:"unit" json:"unit"`
	ResetRule string `yaml:"reset_rule" json:"reset_rule"`
}

// Duration returns the fixed span of a 5h or weekly window. Monthly windows
// have no fixed span and report zero.
func (w QuotaPoolWindowConfig) Duration() time.Duration {
	switch w.Kind {
	case QuotaPoolWindow5h:
		return 5 * time.Hour
	case QuotaPoolWindowWeekly:
		return 7 * 24 * time.Hour
	}
	return 0
}

// Bounds returns the window that contains now. ok is false for a window that
// is not fully configured.
func (w QuotaPoolWindowConfig) Bounds(now time.Time) (start, end time.Time, ok bool) {
	anchor, err := time.Parse(time.RFC3339, w.ResetRule)
	if err != nil || w.Limit <= 0 || (w.Unit != QuotaPoolUnitRequests && w.Unit != QuotaPoolUnitTokens) {
		return time.Time{}, time.Time{}, false
	}
	now = now.UTC()
	if span := w.Duration(); span > 0 {
		anchor = anchor.UTC()
		remainder := now.Sub(anchor) % span
		if remainder < 0 {
			remainder += span
		}
		start = now.Add(-remainder)
		return start, start.Add(span), true
	}
	anchor = anchor.UTC()
	if w.Kind != QuotaPoolWindowMonthly || anchor.Day() > 28 {
		return time.Time{}, time.Time{}, false
	}
	start = time.Date(now.Year(), now.Month(), anchor.Day(), anchor.Hour(), anchor.Minute(), anchor.Second(), anchor.Nanosecond(), time.UTC)
	if now.Before(start) {
		start = start.AddDate(0, -1, 0)
	}
	return start, start.AddDate(0, 1, 0), true
}

// IsQuotaHeaderProvider reports the providers whose quota windows are read from
// response headers. Their pools are registered without configuration, so a
// counted pool cannot be declared for them.
func IsQuotaHeaderProvider(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "claude", "codex":
		return true
	}
	return false
}

// NormalizeQuotaPools trims the pool fields so matching is exact.
func (cfg *Config) NormalizeQuotaPools() {
	if cfg == nil {
		return
	}
	pools := cfg.Routing.QuotaRouting.Pools
	for i := range pools {
		pools[i].Name = strings.TrimSpace(pools[i].Name)
		pools[i].Provider = strings.ToLower(strings.TrimSpace(pools[i].Provider))
		for j := range pools[i].Windows {
			window := &pools[i].Windows[j]
			window.Kind = strings.ToLower(strings.TrimSpace(window.Kind))
			window.Unit = strings.ToLower(strings.TrimSpace(window.Unit))
			window.ResetRule = strings.TrimSpace(window.ResetRule)
		}
	}
}

// ValidateQuotaPools checks the counted pools before they take effect. It is
// a no-op while quota routing is disabled.
func (cfg *Config) ValidateQuotaPools() error {
	if cfg == nil || !cfg.Routing.QuotaRouting.Enabled {
		return nil
	}
	names, providers := map[string]bool{}, map[string]bool{}
	for i, pool := range cfg.Routing.QuotaRouting.Pools {
		if pool.Name == "" {
			return fmt.Errorf("routing.quota-routing.pools[%d].name is required", i)
		}
		if pool.Provider == "" {
			return fmt.Errorf("routing.quota-routing.pools[%d].provider is required", i)
		}
		if names[pool.Name] {
			return fmt.Errorf("routing.quota-routing.pools[%d].name %q is already registered", i, pool.Name)
		}
		if providers[pool.Provider] {
			return fmt.Errorf("routing.quota-routing.pools[%d].provider %q is already registered", i, pool.Provider)
		}
		names[pool.Name], providers[pool.Provider] = true, true
		if IsQuotaHeaderProvider(pool.Provider) {
			return fmt.Errorf("routing.quota-routing.pools[%d]: provider %q reports quota headers, so its windows are read from responses instead of counted", i, pool.Provider)
		}
		if len(pool.Windows) == 0 {
			return fmt.Errorf("routing.quota-routing.pools[%d].windows is required", i)
		}
		kinds := map[string]bool{}
		for j, window := range pool.Windows {
			path := fmt.Sprintf("routing.quota-routing.pools[%d].windows[%d]", i, j)
			switch window.Kind {
			case QuotaPoolWindow5h, QuotaPoolWindowWeekly, QuotaPoolWindowMonthly:
			default:
				return fmt.Errorf("%s.kind must be %q, %q or %q", path, QuotaPoolWindow5h, QuotaPoolWindowWeekly, QuotaPoolWindowMonthly)
			}
			if window.Limit <= 0 {
				return fmt.Errorf("%s.limit must be positive", path)
			}
			switch window.Unit {
			case QuotaPoolUnitRequests, QuotaPoolUnitTokens:
			default:
				return fmt.Errorf("%s.unit must be %q or %q", path, QuotaPoolUnitRequests, QuotaPoolUnitTokens)
			}
			anchor, errParse := time.Parse(time.RFC3339, window.ResetRule)
			if errParse != nil {
				return fmt.Errorf("%s.reset_rule must be an RFC3339 time", path)
			}
			if window.Kind == QuotaPoolWindowMonthly && anchor.UTC().Day() > 28 {
				return fmt.Errorf("%s.reset_rule: a monthly anchor uses days 1 to 28", path)
			}
			if kinds[window.Kind] {
				return fmt.Errorf("%s repeats kind %q", path, window.Kind)
			}
			kinds[window.Kind] = true
		}
	}
	return nil
}
