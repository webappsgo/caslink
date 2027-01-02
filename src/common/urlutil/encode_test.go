package urlutil

import "testing"

func TestBuildAPIURLEncodesConfiguredVersionAndPathParameters(t *testing.T) {
	got := BuildAPIURL("https://example.test/instance/", "/api/{api_version}/users/{username}/urls/{code}", map[string]string{
		"api_version": "v2",
		"username":    "name/with space",
		"code":        "a+b%2Fc",
	}, nil)
	want := "https://example.test/instance/api/v2/users/name%2Fwith%20space/urls/a+b%252Fc"
	if got != want {
		t.Fatalf("BuildAPIURL() = %q, want %q", got, want)
	}
}

func TestBuildAPIURLEncodesQueryParametersAndPreservesBasePath(t *testing.T) {
	got := BuildAPIURL("https://example.test/instance?keep=yes", "/api/{api_version}/search", map[string]string{
		"api_version": "v1",
	}, map[string]string{"q": "a & b", "limit": "10"})
	want := "https://example.test/instance/api/v1/search?keep=yes&limit=10&q=a+%26+b"
	if got != want {
		t.Fatalf("BuildAPIURL() = %q, want %q", got, want)
	}
}

func TestBuildAPIURLRejectsInvalidInputs(t *testing.T) {
	for _, input := range [][2]string{{"not a URL", "/api/{api_version}/healthz"}, {"https://example.test", "api/{api_version}/healthz"}, {"https://example.test", "/api/{api_version}/healthz?x=1"}} {
		if got := BuildAPIURL(input[0], input[1], map[string]string{"api_version": "v1"}, nil); got != "" {
			t.Errorf("BuildAPIURL(%q, %q) = %q, want empty", input[0], input[1], got)
		}
	}
}

func TestEncodePathAndQueryHelpers(t *testing.T) {
	if got, want := EncodePathSegment("a/b"), "a%2Fb"; got != want {
		t.Errorf("EncodePathSegment() = %q, want %q", got, want)
	}
	if got, want := EncodeQueryValue("a & b"), "a+%26+b"; got != want {
		t.Errorf("EncodeQueryValue() = %q, want %q", got, want)
	}
	if got, want := BuildQueryString(map[string]string{"b": "two", "a": "one"}), "a=one&b=two"; got != want {
		t.Errorf("BuildQueryString() = %q, want %q", got, want)
	}
}
