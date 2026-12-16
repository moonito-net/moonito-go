package moonitogo

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUrlsMatch(t *testing.T) {
	cases := []struct {
		current string
		target  string
		want    bool
	}{
		{"https://example.com/path?x=1", "https://example.com/path?x=1", true},
		{"https://example.com/path?x=1", "/path?x=1", true},
		{"https://example.com/path", "/path", true},
		{"https://example.com/path", "/other", false},
		{"https://example.com/path?x=403", "403", false},
		{"https://example.com/post/14035", "403", false},
		{"https://example.com/path?next=/blocked", "/blocked", false},
		{"https://example.com/blocked?from=1", "/blocked", true},
	}

	for _, tc := range cases {
		if got := urlsMatch(tc.current, tc.target); got != tc.want {
			t.Fatalf("urlsMatch(%q, %q) = %v; want %v", tc.current, tc.target, got, tc.want)
		}
	}
}

func TestEvaluateVisitor_NoProtect(t *testing.T) {
	client := New(Config{IsProtected: false})
	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	rec := httptest.NewRecorder()

	if err := client.EvaluateVisitor(rec, req); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
}

func TestIsValidIP(t *testing.T) {
	valids := []string{"127.0.0.1", "::1", "8.8.8.8"}
	for _, ip := range valids {
		if !isValidIP(ip) {
			t.Fatalf("expected ip %s to be valid", ip)
		}
	}
	if isValidIP("not-an-ip") {
		t.Fatalf("expected invalid ip to be false")
	}
}

func TestClientIP(t *testing.T) {
	c := New(Config{TrustedProxies: []string{"203.0.113.10"}})
	cases := []struct {
		name, remote, cf, xff, want string
	}{
		{"direct visitor, forged XFF ignored", "8.8.8.8:1234", "", "1.2.3.4", "8.8.8.8"},
		{"direct visitor, forged CF ignored", "8.8.8.8:1234", "1.2.3.4", "", "8.8.8.8"},
		{"via Cloudflare", "172.70.1.1:443", "36.85.5.5", "36.85.5.5, 172.70.1.1", "36.85.5.5"},
		{"via local nginx", "127.0.0.1:5555", "", "36.85.5.5", "36.85.5.5"},
		{"via CDN chain behind nginx", "10.0.0.2:5555", "", "1.2.3.4, 36.85.5.5, 10.0.0.9", "36.85.5.5"},
		{"via listed public proxy", "203.0.113.10:80", "", "36.85.5.5", "36.85.5.5"},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		r.RemoteAddr = tc.remote
		if tc.cf != "" {
			r.Header.Set("CF-Connecting-IP", tc.cf)
		}
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := c.clientIP(r); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}

func apiReturning(status int, body string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
}

func protectedPage(client *Client) http.Handler {
	return client.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("SECRET PAGE"))
	}))
}

func TestMiddlewareBlocksWithoutLeakingPage(t *testing.T) {
	api := apiReturning(200, `{"data":{"status":{"need_to_block":true}}}`)
	defer api.Close()
	client := New(Config{IsProtected: true, APIPublicKey: "p", APISecretKey: "s", UnwantedVisitorTo: "https://google.com", UnwantedVisitorAction: 1, Endpoint: api.URL})

	rec := httptest.NewRecorder()
	protectedPage(client).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))

	if rec.Code != http.StatusFound || strings.Contains(rec.Body.String(), "SECRET PAGE") {
		t.Fatalf("blocked visitor got %d %q", rec.Code, rec.Body.String())
	}
}

func TestMiddlewareFailsOpen(t *testing.T) {
	for _, api := range []*httptest.Server{
		apiReturning(403, `{"error":{"message":["The example.com domain is not verified."]}}`),
		apiReturning(502, `<html>Bad Gateway</html>`),
	} {
		client := New(Config{IsProtected: true, APIPublicKey: "p", APISecretKey: "s", Endpoint: api.URL})
		rec := httptest.NewRecorder()
		protectedPage(client).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
		api.Close()

		if rec.Code != http.StatusOK || rec.Body.String() != "SECRET PAGE" {
			t.Fatalf("API failure should let the visitor through, got %d %q", rec.Code, rec.Body.String())
		}
	}
}

// A URL that only contains the block target is still checked, while the block
// page itself is not, or a blocked visitor would be redirected forever.
func TestOnlyTheBlockPageSkipsTheCheck(t *testing.T) {
	calls := 0
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Write([]byte(`{"data":{"status":{"need_to_block":true,"detect_activity":"bot"}}}`))
	}))
	defer api.Close()

	cases := []struct {
		target  string
		path    string
		checked bool
	}{
		{"403", "/?x=403", true},
		{"403", "/post/14035", true},
		{"/blocked", "/?next=/blocked", true},
		{"/blocked", "/blocked", false},
		{"/blocked", "/blocked?from=1", false},
		{"http://example.com/blocked?why=bot", "/blocked?why=bot", false},
		{"http://example.com/blocked?why=bot", "/blocked", true},
	}

	for _, tc := range cases {
		calls = 0
		client := New(Config{
			IsProtected: true, APIPublicKey: "p", APISecretKey: "s",
			UnwantedVisitorTo: tc.target, UnwantedVisitorAction: 1, Endpoint: api.URL,
		})
		request := httptest.NewRequest("GET", "http://example.com"+tc.path, nil)
		request.RemoteAddr = "8.8.8.8:1234"
		request.Header.Set("User-Agent", "Mozilla/5.0")
		answer := httptest.NewRecorder()

		client.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("page"))
		})).ServeHTTP(answer, request)

		if (calls == 1) != tc.checked {
			t.Errorf("target %q, path %q: API calls %d; want checked=%v", tc.target, tc.path, calls, tc.checked)
		}
		if leaked := strings.Contains(answer.Body.String(), "page") && answer.Code == 200; leaked == tc.checked {
			t.Errorf("target %q, path %q: page served=%v; want %v", tc.target, tc.path, leaked, !tc.checked)
		}
	}
}
