package requestprivacy

import (
	"context"
	"net/http"
)

type signalKey struct{}

// Signals carries privacy choices honored for the lifetime of one request.
type Signals struct {
	GPCOptOut bool
	DNTOptOut bool
}

func (s Signals) OptOut() bool { return s.GPCOptOut || s.DNTOptOut }

// WithSignals attaches browser privacy signals to the request context.
func WithSignals(ctx context.Context, signals Signals) context.Context {
	return context.WithValue(ctx, signalKey{}, signals)
}

// FromRequest returns the privacy signals attached by middleware.
func FromRequest(r *http.Request) Signals {
	if r == nil {
		return Signals{}
	}
	if signals, ok := r.Context().Value(signalKey{}).(Signals); ok {
		return signals
	}
	return Signals{}
}

// GPCOptOut reports whether Global Privacy Control was honored for the request.
func GPCOptOut(r *http.Request) bool { return FromRequest(r).GPCOptOut }

// AnyOptOut reports whether an enabled browser privacy signal requires
// nonessential processing and cookies to be skipped.
func AnyOptOut(r *http.Request) bool { return FromRequest(r).OptOut() }
