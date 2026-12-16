package requestprivacy

import (
	"net/http/httptest"
	"testing"
)

func TestRequestSignalsDefaultToNoOptOut(t *testing.T) {
	if got := FromRequest(nil); got != (Signals{}) {
		t.Fatalf("FromRequest(nil) = %#v, want empty signals", got)
	}
	req := httptest.NewRequest("GET", "/", nil)
	if got := FromRequest(req); got != (Signals{}) || AnyOptOut(req) || GPCOptOut(req) {
		t.Fatalf("request without signals = %#v; opt-out flags must be false", got)
	}
}

func TestRequestSignalsPreserveGPCAndDNT(t *testing.T) {
	for _, test := range []struct {
		name string
		want Signals
	}{
		{name: "GPC", want: Signals{GPCOptOut: true}},
		{name: "DNT", want: Signals{DNTOptOut: true}},
		{name: "both", want: Signals{GPCOptOut: true, DNTOptOut: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			req = req.WithContext(WithSignals(req.Context(), test.want))
			if got := FromRequest(req); got != test.want {
				t.Fatalf("FromRequest() = %#v, want %#v", got, test.want)
			}
			if !AnyOptOut(req) {
				t.Fatal("AnyOptOut() = false, want true")
			}
			if GPCOptOut(req) != test.want.GPCOptOut {
				t.Fatalf("GPCOptOut() = %v, want %v", GPCOptOut(req), test.want.GPCOptOut)
			}
		})
	}
}
