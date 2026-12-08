package config

import (
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestNightShiftContainsDefaultWindow(t *testing.T) {
	shift := NightShift{Enabled: true}
	pacific, err := time.LoadLocation(DefaultNightShiftTimezone)
	if err != nil {
		t.Fatal(err)
	}
	// 2026-12-09 03:00 Pacific is 11:00 UTC the same day.
	at := func(hour, minute int) time.Time {
		return time.Date(2026, 12, 9, hour, minute, 0, 0, pacific)
	}
	for _, tc := range []struct {
		name string
		now  time.Time
		want bool
	}{
		{name: "before midnight", now: at(23, 59).Add(-24 * time.Hour), want: false},
		{name: "start inclusive", now: at(0, 0), want: true},
		{name: "inside", now: at(3, 0), want: true},
		{name: "last minute", now: at(5, 59), want: true},
		{name: "end exclusive", now: at(6, 0), want: false},
		{name: "daytime", now: at(12, 0), want: false},
		{name: "late evening", now: at(23, 59), want: false},
	} {
		if got := shift.Contains(tc.now); got != tc.want {
			t.Fatalf("%s: Contains = %v, want %v", tc.name, got, tc.want)
		}
	}
	// The window is read in its zone, not in UTC: 03:00 Pacific is 11:00 UTC.
	if shift.Contains(at(3, 0).UTC()) != true {
		t.Fatal("window must be evaluated in its configured zone")
	}
}

func TestNightShiftContainsWrapsMidnightAndFollowsZone(t *testing.T) {
	pacific, err := time.LoadLocation(DefaultNightShiftTimezone)
	if err != nil {
		t.Fatal(err)
	}
	shift := NightShift{Enabled: true, Start: "22:00", End: "06:00", Timezone: DefaultNightShiftTimezone}
	day := func(hour, minute int) time.Time {
		return time.Date(2026, 7, 9, hour, minute, 0, 0, pacific)
	}
	for _, tc := range []struct {
		name string
		now  time.Time
		want bool
	}{
		{name: "evening inside", now: day(22, 0), want: true},
		{name: "before start", now: day(21, 59), want: false},
		{name: "after midnight", now: day(2, 0), want: true},
		{name: "after end", now: day(6, 0), want: false},
	} {
		if got := shift.Contains(tc.now); got != tc.want {
			t.Fatalf("%s: Contains = %v, want %v", tc.name, got, tc.want)
		}
	}
	// PDT is UTC-7: 02:30 Pacific on a summer day is 09:30 UTC.
	if !shift.Contains(time.Date(2026, 7, 9, 9, 30, 0, 0, time.UTC)) {
		t.Fatal("window must follow daylight saving time in its zone")
	}
	if shift.Contains(time.Date(2026, 7, 9, 13, 30, 0, 0, time.UTC)) {
		t.Fatal("06:30 Pacific must fall outside a 22:00 to 06:00 window")
	}
}

func TestNightShiftContainsRefusesInactiveOrUnusableWindow(t *testing.T) {
	now := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		shift NightShift
	}{
		{name: "zero value", shift: NightShift{}},
		{name: "disabled with a valid window", shift: NightShift{Enabled: false, Start: "00:00", End: "06:00", Timezone: DefaultNightShiftTimezone}},
		{name: "enabled with an unknown zone", shift: NightShift{Enabled: true, Timezone: "Mars/Olympus_Mons"}},
		{name: "enabled with an unparsable start", shift: NightShift{Enabled: true, Start: "midnight"}},
		{name: "enabled with an unparsable end", shift: NightShift{Enabled: true, End: "6 o'clock"}},
		{name: "enabled with an empty window", shift: NightShift{Enabled: true, Start: "06:00", End: "06:00"}},
	} {
		if got := tc.shift.Contains(now); got {
			t.Fatalf("%s: Contains = true, want false", tc.name)
		}
	}
}

func TestValidateNightShift(t *testing.T) {
	// A disabled block is never an error, whatever it holds.
	disabled := &Config{Routing: RoutingConfig{NightShift: NightShift{Enabled: false, Start: "whenever", End: "soon", Timezone: "Nowhere/Land"}}}
	if err := disabled.ValidateNightShift(); err != nil {
		t.Fatalf("disabled night shift must not validate: %v", err)
	}
	if err := (&Config{}).ValidateNightShift(); err != nil {
		t.Fatalf("absent night shift must not validate: %v", err)
	}
	for _, tc := range []struct {
		name  string
		shift NightShift
	}{
		{name: "defaults", shift: NightShift{Enabled: true}},
		{name: "explicit window", shift: NightShift{Enabled: true, Start: "22:00", End: "06:00", Timezone: "America/Los_Angeles"}},
		{name: "UTC", shift: NightShift{Enabled: true, Start: "00:00", End: "06:00", Timezone: "UTC"}},
	} {
		if err := (&Config{Routing: RoutingConfig{NightShift: tc.shift}}).ValidateNightShift(); err != nil {
			t.Fatalf("%s: ValidateNightShift = %v, want nil", tc.name, err)
		}
	}
	for _, tc := range []struct {
		name   string
		shift  NightShift
		prefix string
	}{
		{name: "bad start", shift: NightShift{Enabled: true, Start: "3am"}, prefix: "night-shift.start"},
		{name: "12-hour clock", shift: NightShift{Enabled: true, Start: "12:00 AM"}, prefix: "night-shift.start"},
		{name: "bad end", shift: NightShift{Enabled: true, End: "-1:00"}, prefix: "night-shift.end"},
		{name: "bad zone", shift: NightShift{Enabled: true, Timezone: "Pacific Standard Time"}, prefix: "night-shift.timezone"},
	} {
		err := (&Config{Routing: RoutingConfig{NightShift: tc.shift}}).ValidateNightShift()
		if err == nil || !strings.HasPrefix(err.Error(), tc.prefix) {
			t.Fatalf("%s: ValidateNightShift = %v, want an error naming %s", tc.name, err, tc.prefix)
		}
	}
}

func TestNightShiftConfigBlockParsesAndDefaultsOff(t *testing.T) {
	// The block lives under routing, where selection behavior is grouped.
	for _, tc := range []struct {
		name string
		yaml string
		want NightShift
	}{
		{name: "absent", yaml: "routing:\n  strategy: round-robin\n", want: NightShift{}},
		{
			name: "enabled block",
			yaml: "routing:\n  night-shift:\n    enabled: true\n    start: \"00:00\"\n    end: \"06:00\"\n    timezone: America/Los_Angeles\n",
			want: NightShift{Enabled: true, Start: "00:00", End: "06:00", Timezone: "America/Los_Angeles"},
		},
		{
			name: "disabled block keeps its window",
			yaml: "routing:\n  night-shift:\n    enabled: false\n    start: \"22:00\"\n    end: \"06:00\"\n    timezone: America/Los_Angeles\n",
			want: NightShift{Enabled: false, Start: "22:00", End: "06:00", Timezone: "America/Los_Angeles"},
		},
		{
			name: "enabled with defaults",
			yaml: "routing:\n  night-shift:\n    enabled: true\n",
			want: NightShift{Enabled: true},
		},
	} {
		var cfg Config
		if err := yaml.Unmarshal([]byte(tc.yaml), &cfg); err != nil {
			t.Fatalf("%s: yaml.Unmarshal() error = %v", tc.name, err)
		}
		if cfg.Routing.NightShift != tc.want {
			t.Fatalf("%s: NightShift = %+v, want %+v", tc.name, cfg.Routing.NightShift, tc.want)
		}
		if got := cfg.Routing.NightShift.Contains(time.Date(2026, 12, 9, 11, 0, 0, 0, time.UTC)); got != tc.want.Enabled {
			t.Fatalf("%s: Contains at 03:00 Pacific = %v, want %v", tc.name, got, tc.want.Enabled)
		}
	}
}

func TestNightShiftSurvivesRuntimeClone(t *testing.T) {
	cfg := &Config{Routing: RoutingConfig{NightShift: NightShift{Enabled: true, Start: "01:00", End: "05:00", Timezone: "Europe/Berlin"}}}
	cloned := cfg.CloneForRuntime()
	cloned.Routing.NightShift.Start = "23:00"
	if cfg.Routing.NightShift.Start != "01:00" {
		t.Fatalf("runtime clone shares the night shift with its source: %+v", cfg.Routing.NightShift)
	}
}
