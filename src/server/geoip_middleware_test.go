package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/geoip"
	"github.com/webappsgo/caslink/src/server/store"
)

func TestGeoIPMiddlewareFailsOpenWithoutCountryDatabase(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	service, err := geoip.New(config.GeoIPConfig{
		AllowCountries:  []string{"US"},
		UnknownBehavior: "block",
		TorBehavior:     "block",
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })

	server := &Server{store: st, geoip: service}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	for _, test := range []struct {
		name, remoteAddr, host string
	}{
		{name: "unknown public address", remoteAddr: "8.8.8.8:12345", host: "links.example.test"},
		{name: "private address", remoteAddr: "10.0.0.8:12345", host: "links.example.test"},
		{name: "unconfigured onion host is not Tor", remoteAddr: "8.8.8.8:12345", host: "exampleonionaddress.onion"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://"+test.host+"/public", nil)
			request.RemoteAddr = test.remoteAddr
			response := httptest.NewRecorder()
			server.geoIPMiddleware(next).ServeHTTP(response, request)
			if response.Code != http.StatusNoContent {
				t.Fatalf("GeoIP middleware status = %d, want %d; body=%s", response.Code, http.StatusNoContent, response.Body.String())
			}
			if response.Header().Get("Cache-Control") == "no-store" {
				t.Fatal("GeoIP middleware marked an allowed request as denied")
			}
		})
	}
}
