package sift

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrScanOutsideWindow means the engagement's testing window is closed or unreadable, so no active scan may start.
var ErrScanOutsideWindow = errors.New("the engagement testing window is closed")

// EngagementSettings are the user-only facts that describe an authorised test.
// A set window is enforced; the rest is recorded & printed in the report.
type EngagementSettings struct {
	Name, Client, Reference, AuthorisedBy, Tester string
	WindowStart, WindowEnd                        string
	// ReportTemplate is the visual template pentest_report uses when the call names none.
	ReportTemplate string
}

// EngagementEndpoint reads the settings on every call so an edit applies at once.
type EngagementEndpoint struct {
	Settings func() EngagementSettings
}

func (e EngagementEndpoint) get() EngagementSettings {
	if e.Settings == nil {
		return EngagementSettings{}
	}
	return e.Settings()
}

// ParseWindowTime reads RFC 3339, or a date (YYYY-MM-DD) in the host's local zone.
func ParseWindowTime(s string, endOfDay bool) (time.Time, error) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	t, err := time.ParseInLocation("2006-01-02", s, time.Local)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is neither RFC 3339 nor a YYYY-MM-DD date", s)
	}
	if endOfDay {
		t = t.AddDate(0, 0, 1).Add(-time.Second)
	}
	return t, nil
}

// Window returns the bounds, & whether any bound is set. A set but unreadable
// bound is an error, never an open window.
func (s EngagementSettings) Window() (start, end time.Time, set bool, err error) {
	if strings.TrimSpace(s.WindowStart) != "" {
		set = true
		if start, err = ParseWindowTime(s.WindowStart, false); err != nil {
			return start, end, set, fmt.Errorf("window_start: %w", err)
		}
	}
	if strings.TrimSpace(s.WindowEnd) != "" {
		set = true
		if end, err = ParseWindowTime(s.WindowEnd, true); err != nil {
			return start, end, set, fmt.Errorf("window_end: %w", err)
		}
	}
	if !start.IsZero() && !end.IsZero() && end.Before(start) {
		return start, end, set, errors.New("window_end is before window_start")
	}
	return start, end, set, nil
}

// CheckWindow refuses at a time outside the window, or when the window cannot be read.
func (s EngagementSettings) CheckWindow(now time.Time) error {
	start, end, set, err := s.Window()
	switch {
	case err != nil:
		return fmt.Errorf("%w: %w", ErrScanOutsideWindow, err)
	case !set:
		return nil
	case !start.IsZero() && now.Before(start):
		return fmt.Errorf("%w: it opens %s", ErrScanOutsideWindow, start.Format(time.RFC3339))
	case !end.IsZero() && now.After(end):
		return fmt.Errorf("%w: it closed %s", ErrScanOutsideWindow, end.Format(time.RFC3339))
	}
	return nil
}
