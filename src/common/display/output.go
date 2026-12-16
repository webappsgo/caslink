// Package display provides terminal capability detection for caslink binaries.
package display

import (
	"os"
	"sync"

	"golang.org/x/term"
)

var outputPreference struct {
	sync.RWMutex
	color *bool
	emoji *bool
}

// SetOutputPreferences configures explicit process-level output preferences.
// A nil preference leaves the corresponding behavior automatic.
func SetOutputPreferences(color, emoji *bool) {
	outputPreference.Lock()
	defer outputPreference.Unlock()
	outputPreference.color = cloneBool(color)
	outputPreference.emoji = cloneBool(emoji)
}

// ColorEnabled reports whether ANSI color may be written to stdout.
func ColorEnabled(forceColor *bool) bool {
	outputPreference.RLock()
	configured := cloneBool(outputPreference.color)
	outputPreference.RUnlock()
	return colorEnabled(term.IsTerminal(int(os.Stdout.Fd())), os.Getenv("TERM"), os.Getenv("NO_COLOR"), configured, forceColor)
}

// EmojiEnabled reports whether emoji may be written to stdout.
func EmojiEnabled() bool {
	outputPreference.RLock()
	configured := cloneBool(outputPreference.emoji)
	outputPreference.RUnlock()
	return emojiEnabled(term.IsTerminal(int(os.Stdout.Fd())), os.Getenv("TERM"), os.Getenv("NO_COLOR"), configured)
}

func colorEnabled(isTTY bool, terminal, noColor string, configured, forceColor *bool) bool {
	if !isTTY {
		return false
	}
	if noColor != "" {
		return false
	}
	if forceColor != nil {
		return *forceColor
	}
	if terminal == "dumb" {
		return false
	}
	if configured != nil {
		return *configured
	}
	return noColor == ""
}

func emojiEnabled(isTTY bool, terminal, noColor string, configured *bool) bool {
	if !isTTY || terminal == "dumb" {
		return false
	}
	if noColor != "" {
		return false
	}
	if configured != nil {
		return *configured
	}
	return noColor == ""
}

func cloneBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}
