package jsonutil

import (
	"bytes"
	"testing"
)

func TestWriteUsesTwoSpaceIndentAndOneTrailingNewline(t *testing.T) {
	var output bytes.Buffer
	if err := Write(&output, map[string]any{"data": map[string]int{"count": 2}}); err != nil {
		t.Fatal(err)
	}
	want := "{\n  \"data\": {\n    \"count\": 2\n  }\n}\n"
	if output.String() != want {
		t.Fatalf("JSON output = %q, want %q", output.String(), want)
	}
}
