package jsonutil

import (
	"bytes"
	"encoding/json"
	"strings"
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

type sanitizerResponse struct {
	PublicURL string `json:"public_url"`
	Message   string `json:"message"`
	Stack     string `json:"stack"`
	Network   string `json:"network"`
	Internal  string
	Debug     string `json:"_debug" dev_only:"true"`
	Hidden    string
}

func TestWriteSanitizesTaggedFieldsAndSensitiveValues(t *testing.T) {
	longMessage := strings.Repeat("m", 201)
	longStack := strings.Repeat("s", 2049)
	value := sanitizerResponse{
		PublicURL: "https://example.test/path?Token=secret&keep=yes&api_key=private",
		Message:   longMessage,
		Stack:     longStack,
		Network:   "connect to 192.168.1.20 from /home/alice/app and 172.16.0.4",
		Debug:     "trace",
		Hidden:    "not tagged",
	}
	var output bytes.Buffer
	if err := WriteWithDebug(&output, &value, false); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(output.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if _, exists := got["Internal"]; exists {
		t.Fatal("untagged field was serialized")
	}
	if _, exists := got["_debug"]; exists {
		t.Fatal("debug-only field was serialized while debug is off")
	}
	if got["public_url"] != "https://example.test/path?keep=yes" {
		t.Fatalf("public_url = %q", got["public_url"])
	}
	message := got["message"].(string)
	if len([]rune(message)) != 200 {
		t.Fatalf("message was not sanitized and truncated: %q", message)
	}
	network := got["network"].(string)
	if strings.Contains(network, "/home/alice") || strings.Contains(network, "192.168.1.20") || strings.Contains(network, "172.16.0.4") {
		t.Fatalf("network string was not redacted: %q", network)
	}
	if len([]rune(got["stack"].(string))) != 2048 {
		t.Fatalf("stack length = %d, want 2048", len([]rune(got["stack"].(string))))
	}
}

func TestWritePreservesByteSliceJSONEncoding(t *testing.T) {
	var output bytes.Buffer
	value := struct {
		Data  []byte `json:"data"`
		Empty []byte `json:"empty"`
	}{Data: []byte{1, 2}}
	if err := WriteWithDebug(&output, value, false); err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(output.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if string(got["data"]) != `"AQI="` || string(got["empty"]) != "null" {
		t.Fatalf("byte slice JSON = data:%s empty:%s, want base64 string and null", got["data"], got["empty"])
	}
}

func TestWriteIncludesDebugOnlyFieldOnlyWhenEnabled(t *testing.T) {
	value := sanitizerResponse{Debug: "trace"}
	var output bytes.Buffer
	if err := WriteWithDebug(&output, value, true); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(output.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["_debug"] != "trace" {
		t.Fatalf("debug field = %v, want trace", got["_debug"])
	}
}

func TestWriteDoesNotTreatSecurityPublicKeyAsURL(t *testing.T) {
	publicKey := "-----BEGIN PGP PUBLIC KEY BLOCK-----\n" + strings.Repeat("A", 600) + "\n-----END PGP PUBLIC KEY BLOCK-----"
	var output bytes.Buffer
	value := struct {
		SecurityPublicKey string `json:"security_public_key"`
		PublicURL         string `json:"public_url"`
	}{SecurityPublicKey: publicKey, PublicURL: "https://example.test/" + strings.Repeat("a", 300)}
	if err := WriteWithDebug(&output, value, false); err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(output.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["security_public_key"] != publicKey {
		t.Fatalf("security public key length = %d, want %d", len(got["security_public_key"]), len(publicKey))
	}
	if len([]rune(got["public_url"])) != 256 {
		t.Fatalf("public URL length = %d, want 256", len([]rune(got["public_url"])))
	}
}

func TestWritePreservesTaggedFieldsFromEmbeddedStructs(t *testing.T) {
	type Entity struct {
		Name string `json:"name"`
	}
	type creationOptions struct {
		Entity
		ID string `json:"id"`
	}

	var output bytes.Buffer
	if err := Write(&output, creationOptions{Entity: Entity{Name: "Caslink"}, ID: "caslink.test"}); err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(output.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["name"] != "Caslink" || got["id"] != "caslink.test" {
		t.Fatalf("embedded JSON output = %#v, want name and id", got)
	}
}

func TestWritePreservesApplicationRedirectRoutes(t *testing.T) {
	type response struct {
		Redirect ApplicationRoute `json:"redirect"`
	}
	var output bytes.Buffer
	if err := Write(&output, response{Redirect: ApplicationRoute("/users/dashboard?tab=security&token=private")}); err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(output.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["redirect"] != "/users/dashboard?tab=security" {
		t.Fatalf("redirect = %q, want sanitized application route", got["redirect"])
	}
	output.Reset()
	if err := Write(&output, map[string]string{"redirect": "/users/dashboard"}); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(output.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["redirect"] == "/users/dashboard" {
		t.Fatal("untyped redirect route bypassed filesystem path redaction")
	}
	for _, route := range []string{"https://evil.example/users", "//evil.example/users", "/users/%2e%2e/etc/passwd", "/users/settings#fragment"} {
		output.Reset()
		if err := Write(&output, response{Redirect: ApplicationRoute(route)}); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(output.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["redirect"] != "[redacted]" {
			t.Errorf("unsafe application route %q serialized as %q", route, got["redirect"])
		}
	}

	if sanitized := SanitizeText("/etc/caslink", "message"); strings.Contains(sanitized, "/etc/caslink") {
		t.Fatalf("filesystem path was not redacted from another field: %q", sanitized)
	}
}

func TestSanitizeJSONRedactsSensitiveURLQueryAndPrivateAddresses(t *testing.T) {
	got, err := SanitizeJSON([]byte(`{"url":"https://example.test/?token=x&ok=y","message":"path /etc/caslink and 127.0.0.1"}`))
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]string
	if err := json.Unmarshal(got, &value); err != nil {
		t.Fatal(err)
	}
	if value["url"] != "https://example.test/?ok=y" {
		t.Fatalf("url = %q", value["url"])
	}
	if strings.Contains(value["message"], "/etc/caslink") || strings.Contains(value["message"], "127.0.0.1") {
		t.Fatalf("message was not redacted: %q", value["message"])
	}
}

func TestSanitizeJSONUsesSpecifiedNetworkPatternAndStackByteLimit(t *testing.T) {
	input, err := json.Marshal(map[string]string{
		"network": "private address 10.0.0.1 marker",
		"stack":   strings.Repeat("界", 700),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := SanitizeJSON(input)
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]string
	if err := json.Unmarshal(got, &value); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(value["network"], "10.") {
		t.Fatalf("network prefix was not redacted: %q", value["network"])
	}
	if len(value["stack"]) > 2048 {
		t.Fatalf("stack length = %d bytes, want at most 2048", len(value["stack"]))
	}
}

func TestSanitizeTextRedactsSensitiveValues(t *testing.T) {
	got := SanitizeText("10.0.0.8 /etc/passwd https://example.test/?token=private", "message")
	for _, secret := range []string{"10.0.0.8", "/etc/passwd", "private"} {
		if strings.Contains(got, secret) {
			t.Fatalf("sanitized text contains %q: %q", secret, got)
		}
	}
	if strings.Contains(got, "%20") || !strings.Contains(got, "https://example.test/") {
		t.Fatalf("sanitizing embedded URL changed surrounding text: %q", got)
	}
	withSafeParam := SanitizeText(`details {"callback":"https://example.test/?token=private&keep=yes"}`, "message")
	if strings.Contains(withSafeParam, "private") || !strings.Contains(withSafeParam, "keep=yes") {
		t.Fatalf("embedded URL redaction did not preserve unrelated query parameters: %q", withSafeParam)
	}
	withOtherRedactions := SanitizeText(`{"callback":"https://example.test/?token=private&keep=yes","path":"/etc/caslink 10.0.0.6"}`, "message")
	if !strings.Contains(withOtherRedactions, "keep=yes") {
		t.Fatalf("other string redactions removed unrelated URL parameters: %q", withOtherRedactions)
	}
}
