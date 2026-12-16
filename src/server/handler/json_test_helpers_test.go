package handler

import (
	"encoding/json"
	"testing"
)

func compactJSONForTest(t testing.TB, body string) string {
	t.Helper()
	var value any
	if err := json.Unmarshal([]byte(body), &value); err != nil {
		t.Fatalf("decode JSON response: %v", err)
	}
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("compact JSON response: %v", err)
	}
	return string(data)
}
