package server

import (
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"
)

func TestResponseTimeFloorPadsAuthSensitiveResponses(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		floor  bool
	}{
		{name: "login", status: http.StatusUnauthorized, floor: true},
		{name: "invite token", status: http.StatusNotFound, floor: true},
		{name: "ordinary page", status: http.StatusOK},
		{name: "rate limited", status: http.StatusTooManyRequests},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := "/server/auth/login"
			if test.name == "invite token" {
				path = "/api/v1/server/auth/invite/user/example"
			}
			if test.name == "ordinary page" {
				path = "/server/about"
			}
			recorder := httptest.NewRecorder()
			handler := responseTimeFloorMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
			}))
			started := time.Now()
			handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
			elapsed := time.Since(started)
			if test.floor && test.status != http.StatusTooManyRequests && elapsed < authResponseTimeFloor {
				t.Fatalf("auth response elapsed %s, want at least %s", elapsed, authResponseTimeFloor)
			}
		})
	}
}

func TestResponseTimeFloorKeepsSameEndpointOutcomesWithinBound(t *testing.T) {
	const requestsPerOutcome = 200
	latencies := map[int][]time.Duration{
		http.StatusOK:           make([]time.Duration, 0, requestsPerOutcome),
		http.StatusUnauthorized: make([]time.Duration, 0, requestsPerOutcome),
	}
	handler := responseTimeFloorMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("outcome") == "success" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))

	for request := 0; request < requestsPerOutcome*2; request++ {
		outcome := "success"
		wantStatus := http.StatusOK
		if request%2 == 1 {
			outcome = "failure"
			wantStatus = http.StatusUnauthorized
		}
		response := httptest.NewRecorder()
		started := time.Now()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login?outcome="+outcome, nil))
		elapsed := time.Since(started)
		if response.Code != wantStatus {
			t.Fatalf("request %d status = %d, want %d", request, response.Code, wantStatus)
		}
		if elapsed < authResponseTimeFloor {
			t.Fatalf("request %d outcome %q elapsed %s, want at least %s", request, outcome, elapsed, authResponseTimeFloor)
		}
		latencies[wantStatus] = append(latencies[wantStatus], elapsed)
	}

	successMedian := medianDuration(latencies[http.StatusOK])
	failureMedian := medianDuration(latencies[http.StatusUnauthorized])
	difference := successMedian - failureMedian
	if difference < 0 {
		difference = -difference
	}
	if difference > 25*time.Millisecond {
		t.Fatalf("same-endpoint outcome medians differ by %s: success=%s failure=%s, max %s", difference, successMedian, failureMedian, 25*time.Millisecond)
	}
}

func TestResponseTimeFloorDoesNotPadAlreadySlowResponse(t *testing.T) {
	const naturalDuration = 120 * time.Millisecond
	handler := responseTimeFloorMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(naturalDuration)
		w.WriteHeader(http.StatusOK)
	}))
	started := time.Now()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", nil))
	elapsed := time.Since(started)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusOK)
	}
	if elapsed < naturalDuration {
		t.Fatalf("elapsed %s, want at least natural duration %s", elapsed, naturalDuration)
	}
	if elapsed >= naturalDuration+authResponseTimeFloor {
		t.Fatalf("elapsed %s suggests response was padded after exceeding the floor", elapsed)
	}
}

func medianDuration(values []time.Duration) time.Duration {
	ordered := append([]time.Duration(nil), values...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	middle := len(ordered) / 2
	if len(ordered)%2 == 1 {
		return ordered[middle]
	}
	return (ordered[middle-1] + ordered[middle]) / 2
}
