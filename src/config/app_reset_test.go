package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestAppResetMatchesProjectSpec(t *testing.T) {
	data, err := os.ReadFile("../../SPEC.md")
	if err != nil {
		t.Fatalf("read SPEC.md: %v", err)
	}
	appReset, cutoff, floor, setBy := appResetSettings(string(data))
	if appReset != AppReset {
		t.Fatalf("AppReset = %t, SPEC.md override = %t", AppReset, appReset)
	}
	if cutoff != AppResetCutoff {
		t.Fatalf("AppResetCutoff = %q, SPEC.md override = %q", AppResetCutoff, cutoff)
	}
	if floor != AppResetFloor {
		t.Fatalf("AppResetFloor = %q, SPEC.md override = %q", AppResetFloor, floor)
	}
	if AppReset && setBy != "specification" {
		t.Fatalf("AppReset set_by = %q, want specification", setBy)
	}
	if len(AppResetCutoff) != 12 {
		t.Fatalf("AppResetCutoff = %q, want YYYYMMDDHHMM", AppResetCutoff)
	}
	if _, err := time.ParseInLocation("200601021504", AppResetCutoff, time.UTC); err != nil {
		t.Fatalf("AppResetCutoff = %q: %v", AppResetCutoff, err)
	}
	if AppResetFloor != "" {
		if len(AppResetFloor) != 12 {
			t.Fatalf("AppResetFloor = %q, want empty or YYYYMMDDHHMM", AppResetFloor)
		}
		if _, err := time.ParseInLocation("200601021504", AppResetFloor, time.UTC); err != nil {
			t.Fatalf("AppResetFloor = %q: %v", AppResetFloor, err)
		}
	}
	if AppResetCutoff > time.Now().UTC().Format("200601021504") {
		t.Fatalf("AppResetCutoff = %q is in the future", AppResetCutoff)
	}
}

func TestAppResetSettingsReadsDisabledFloor(t *testing.T) {
	appReset, cutoff, floor, owner := appResetSettings("## App reset\n\napp_reset: false\nreset_floor: 202701010841\nset_by: specification\n")
	if appReset || cutoff != "" || floor != "202701010841" || owner != "specification" {
		t.Fatalf("appResetSettings = (%t, %q, %q, %q), want (false, \"\", \"202701010841\", \"specification\")", appReset, cutoff, floor, owner)
	}
}

func appResetSettings(spec string) (bool, string, string, string) {
	var inFence bool
	var inSection bool
	var values []bool
	var cutoffs []string
	var floors []string
	var owners []string
	for _, rawLine := range strings.Split(spec, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence || strings.HasPrefix(line, "<!--") {
			continue
		}
		if strings.HasPrefix(line, "## ") {
			inSection = line == "## App reset"
			continue
		}
		if !inSection {
			continue
		}
		if strings.HasPrefix(line, "app_reset:") {
			value := strings.TrimSpace(strings.TrimPrefix(line, "app_reset:"))
			values = append(values, IsTruthy(value))
		}
		if strings.HasPrefix(line, "reset_cutoff:") {
			cutoffs = append(cutoffs, strings.TrimSpace(strings.TrimPrefix(line, "reset_cutoff:")))
		}
		if strings.HasPrefix(line, "reset_floor:") {
			floors = append(floors, strings.TrimSpace(strings.TrimPrefix(line, "reset_floor:")))
		}
		if strings.HasPrefix(line, "set_by:") {
			owners = append(owners, strings.TrimSpace(strings.TrimPrefix(line, "set_by:")))
		}
	}
	if len(values) != 1 {
		return false, "", "", ""
	}
	cutoff, owner := "", ""
	if len(cutoffs) == 1 {
		cutoff = cutoffs[0]
	}
	if len(owners) == 1 {
		owner = owners[0]
	}
	floor := ""
	if len(floors) == 1 {
		floor = floors[0]
	}
	return values[0], cutoff, floor, owner
}
