package config

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// Night shift defaults. The window is midnight to 06:00 in the Pacific zone the
// per-account traffic schedule already uses.
const (
	DefaultNightShiftStart    = "00:00"
	DefaultNightShiftEnd      = "06:00"
	DefaultNightShiftTimezone = "America/Los_Angeles"
)

// NightShift is the day/night window table. While enabled, proxy background
// traffic inside the window is released from the short-window account limits;
// the weekly reserve still applies to it. It is disabled by default, and a
// disabled block changes no behavior.
type NightShift struct {
	Enabled  bool   `yaml:"enabled" json:"enabled"`
	Start    string `yaml:"start" json:"start"`
	End      string `yaml:"end" json:"end"`
	Timezone string `yaml:"timezone" json:"timezone"`
}

var nightShiftZones sync.Map // IANA name -> *time.Location

func nightShiftZone(name string) (*time.Location, error) {
	if cached, ok := nightShiftZones.Load(name); ok {
		return cached.(*time.Location), nil
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, err
	}
	nightShiftZones.Store(name, loc)
	return loc, nil
}

// parseNightShiftClock parses a 24-hour HH:MM local clock time into minutes
// after midnight.
func parseNightShiftClock(value string) (int, error) {
	parsed, err := time.Parse("15:04", strings.TrimSpace(value))
	if err != nil {
		return 0, err
	}
	return parsed.Hour()*60 + parsed.Minute(), nil
}

// Contains reports whether now falls inside the night window. Start is
// inclusive and End exclusive, and a window may wrap past midnight. It is false
// while the night shift is disabled or its fields do not parse, so an absent or
// misconfigured block releases nothing.
func (n NightShift) Contains(now time.Time) bool {
	if !n.Enabled {
		return false
	}
	start, errStart := parseNightShiftClock(n.start())
	end, errEnd := parseNightShiftClock(n.end())
	if errStart != nil || errEnd != nil || start == end {
		return false
	}
	loc, errZone := nightShiftZone(n.timezone())
	if errZone != nil {
		return false
	}
	local := now.In(loc)
	minute := local.Hour()*60 + local.Minute()
	if start < end {
		return minute >= start && minute < end
	}
	return minute >= start || minute < end
}

// start returns the configured window start, or the default when unset.
func (n NightShift) start() string {
	if n.Start != "" {
		return n.Start
	}
	return DefaultNightShiftStart
}

// end returns the configured window end, or the default when unset.
func (n NightShift) end() string {
	if n.End != "" {
		return n.End
	}
	return DefaultNightShiftEnd
}

// timezone returns the configured window zone, or the default when unset.
func (n NightShift) timezone() string {
	if n.Timezone != "" {
		return n.Timezone
	}
	return DefaultNightShiftTimezone
}

// ValidateNightShift checks the night-shift window before it can take effect.
// It is a no-op while the night shift is disabled.
func (cfg *Config) ValidateNightShift() error {
	if cfg == nil || !cfg.Routing.NightShift.Enabled {
		return nil
	}
	shift := cfg.Routing.NightShift
	if _, err := parseNightShiftClock(shift.start()); err != nil {
		return fmt.Errorf("night-shift.start must be a 24-hour HH:MM clock time: %w", err)
	}
	if _, err := parseNightShiftClock(shift.end()); err != nil {
		return fmt.Errorf("night-shift.end must be a 24-hour HH:MM clock time: %w", err)
	}
	if _, err := nightShiftZone(shift.timezone()); err != nil {
		return fmt.Errorf("night-shift.timezone must be an IANA time zone: %w", err)
	}
	return nil
}
