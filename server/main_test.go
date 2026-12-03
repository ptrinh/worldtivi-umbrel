package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublic(t *testing.T) {
	for ip, want := range map[string]bool{
		"8.8.8.8": true, "51.79.162.49": true, "2606:4700::1111": true,
		"10.19.222.1": false, "127.0.0.1": false, "169.254.169.254": false, "100.64.0.1": false, "192.168.1.1": false,
		"172.16.0.1": false, "0.0.0.0": false, "224.0.0.1": false, "::1": false, "fe80::1": false, "fd00::1": false,
		"::ffff:10.0.0.1": false, "198.18.0.1": false, "2002:0a00:0001::1": false,
	} {
		if got := public(netip.MustParseAddr(ip)); got != want {
			t.Errorf("public(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestHomeNet(t *testing.T) {
	for ip, want := range map[string]bool{
		"8.8.8.8": true, "192.168.1.20": true, "10.0.0.5": true, "172.16.3.4": true, "fd00::1": true, "::ffff:10.0.0.1": true,
		"127.0.0.1": false, "::1": false, "169.254.169.254": false, "fe80::1": false, "100.64.0.1": false, "0.0.0.0": false, "224.0.0.1": false,
	} {
		if got := homeNet(netip.MustParseAddr(ip)); got != want {
			t.Errorf("homeNet(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestAllowedTarget(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://example.com/a.m3u8": true, "http://8.8.8.8:8080/x": true,
		"ftp://example.com/": false, "http://user:pw@example.com/": false, "http://localhost/": false,
		"http://tv.local/": false, "http://10.0.0.1/": false, "http://2130706433/": false, "http://0x7f000001/": false,
		"http://[::1]/": false, "https://self.example/": false, "http://a.internal./": false, "": false,
	} {
		if got := allowedTarget(raw, "self.example", false) != nil; got != want {
			t.Errorf("allowedTarget(%q) = %v, want %v", raw, got, want)
		}
	}
	// The home network: private addresses and names, never this machine.
	for raw, want := range map[string]bool{
		"http://192.168.1.20:8409/iptv/channels.m3u": true, "http://nas.lan/tv.m3u": true, "http://tv.local/": true, "https://example.com/": true,
		"http://localhost/": false, "http://a.localhost/": false, "http://127.0.0.1/": false, "http://[::1]/": false,
		"http://169.254.169.254/": false, "http://2130706433/": false, "http://self.example/": false,
	} {
		if got := allowedTarget(raw, "self.example", true) != nil; got != want {
			t.Errorf("allowedTarget(%q, home) = %v, want %v", raw, got, want)
		}
	}
}

func TestUpstreamHeaders(t *testing.T) {
	h, ok := upstreamHeaders(`{"Referer":"https://site/","Host":"evil","X-Forwarded-For":"1.2.3.4","Accept-Encoding":"gzip","n":1,"Bad":"a\r\nb"}`)
	if !ok || h.Get("Referer") != "https://site/" || len(h) != 1 {
		t.Errorf("got %v ok=%v", h, ok)
	}
	if _, ok := upstreamHeaders(`[1]`); ok {
		t.Error("an array is not a header object")
	}
}

func TestRewritePlaylist(t *testing.T) {
	base, _ := url.Parse("https://cdn.example/live/index.m3u8")
	in := "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"key.bin\"\n#EXTINF:4,\nseg1.ts\nhttp://other.example/seg2.ts\n"
	out := rewritePlaylist(in, base, func(a string) string { return "P?" + a })
	for _, want := range []string{`URI="P?https://cdn.example/live/key.bin"`, "\nP?https://cdn.example/live/seg1.ts\n", "\nP?http://other.example/seg2.ts\n", "#EXTINF:4,"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// setup: a web dir, an empty data dir and both handlers, with the upstream check opened to the test server.
func setup(t *testing.T) (app, shared http.Handler) {
	t.Helper()
	dir := t.TempDir()
	web := filepath.Join(dir, "web")
	os.MkdirAll(filepath.Join(web, "web-assets"), 0o755)
	os.WriteFile(filepath.Join(web, "index.html"), []byte("<!doctype html>app"), 0o644)
	os.WriteFile(filepath.Join(web, "web-assets", "a.js"), []byte("1"), 0o644)
	share = loadShare(filepath.Join(dir, "share.json"))
	sharePort = "8788"
	sem = make(chan struct{}, 4)
	allowLan = false
	strict, lan = newClient(public), newClient(homeNet)
	return appHandler(static(web)), http.HandlerFunc(sharedHandler)
}

func do(h http.Handler, method, target string, headers map[string]string, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

var fromApp = map[string]string{"x-wt-app": "1", "sec-fetch-site": "same-origin"}

func TestStatic(t *testing.T) {
	app, _ := setup(t)
	if w := do(app, "GET", "/", nil, ""); w.Code != 200 || !strings.Contains(w.Body.String(), "app") || w.Header().Get("cache-control") != "no-cache" {
		t.Errorf("/ = %d %q %q", w.Code, w.Body.String(), w.Header().Get("cache-control"))
	}
	if w := do(app, "GET", "/web-assets/a.js", nil, ""); w.Code != 200 || !strings.Contains(w.Header().Get("cache-control"), "immutable") {
		t.Errorf("asset = %d %q", w.Code, w.Header().Get("cache-control"))
	}
	for _, p := range []string{"/nope", "/web-assets/", "/../share.json", "/web-assets/../../share.json"} {
		if w := do(app, "GET", p, nil, ""); w.Code != 404 {
			t.Errorf("%s = %d, want 404", p, w.Code)
		}
	}
	if w := do(app, "POST", "/", nil, ""); w.Code != 405 {
		t.Errorf("POST / = %d", w.Code)
	}
}

func TestAppProxyIsSameOriginOnly(t *testing.T) {
	app, _ := setup(t)
	for name, h := range map[string]map[string]string{
		"no header":     nil,
		"another site":  {"x-wt-app": "1", "sec-fetch-site": "cross-site"},
		"same site":     {"x-wt-app": "1", "sec-fetch-site": "same-site"},
		"header absent": {"sec-fetch-site": "same-origin"},
	} {
		for _, p := range []string{"/sp/ping", "/sp/share", "/sp/?url=https%3A%2F%2Fexample.com%2F"} {
			if w := do(app, "GET", p, h, ""); w.Code != 403 {
				t.Errorf("%s %s = %d, want 403", name, p, w.Code)
			}
		}
	}
	if w := do(app, "GET", "/sp/ping", fromApp, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Errorf("ping = %d %s", w.Code, w.Body.String())
	}
	// A client without Sec-Fetch-Site (the healthcheck) still needs the header.
	if w := do(app, "GET", "/sp/ping", map[string]string{"x-wt-app": "1"}, ""); w.Code != 200 {
		t.Errorf("ping without sec-fetch-site = %d", w.Code)
	}
	for _, u := range []string{"http://127.0.0.1/", "http://192.168.1.1/", "http://umbrel.local/", "file:///etc/passwd", ""} {
		if w := do(app, "GET", "/sp/?url="+url.QueryEscape(u), fromApp, ""); w.Code != 400 || w.Header().Get("x-wt-error") != "1" {
			t.Errorf("proxy %q = %d, want 400", u, w.Code)
		}
	}
}

type shareOut struct {
	Enabled bool   `json:"enabled"`
	Key     string `json:"key"`
	Port    string `json:"port"`
}

func shareCall(t *testing.T, app http.Handler, method, body string) shareOut {
	t.Helper()
	w := do(app, method, "/sp/share", fromApp, body)
	if w.Code != 200 {
		t.Fatalf("%s /sp/share = %d %s", method, w.Code, w.Body.String())
	}
	var o shareOut
	if err := json.Unmarshal(w.Body.Bytes(), &o); err != nil {
		t.Fatal(err)
	}
	return o
}

func TestShare(t *testing.T) {
	app, shared := setup(t)
	if o := shareCall(t, app, "GET", ""); o.Enabled || o.Key != "" || o.Port != "8788" {
		t.Errorf("fresh state = %+v", o)
	}
	// Off: nothing answers, with or without a key, and no preflight.
	if w := do(shared, "GET", "/ping", map[string]string{"x-wt-key": ""}, ""); w.Code != 403 {
		t.Errorf("shared ping while off = %d", w.Code)
	}
	if w := do(shared, "OPTIONS", "/", map[string]string{"origin": "https://a.example"}, ""); w.Code != 403 {
		t.Errorf("preflight while off = %d", w.Code)
	}

	on := shareCall(t, app, "PUT", `{"enabled":true}`)
	if !on.Enabled || len(on.Key) != 48 {
		t.Fatalf("on = %+v", on)
	}
	if o := shareCall(t, app, "GET", ""); o != on {
		t.Errorf("GET after on = %+v, want %+v", o, on)
	}
	if w := do(shared, "GET", "/ping", map[string]string{"x-wt-key": on.Key, "origin": "https://a.example"}, ""); w.Code != 200 || w.Header().Get("access-control-allow-origin") != "https://a.example" {
		t.Errorf("shared ping = %d, allow-origin %q", w.Code, w.Header().Get("access-control-allow-origin"))
	}
	for _, k := range []string{"", "wrong", on.Key + "0", on.Key[:47]} {
		if w := do(shared, "GET", "/ping", map[string]string{"x-wt-key": k}, ""); w.Code != 401 {
			t.Errorf("key %q = %d, want 401", k, w.Code)
		}
	}
	if w := do(shared, "OPTIONS", "/", map[string]string{"origin": "https://a.example"}, ""); w.Code != 204 || !strings.Contains(w.Header().Get("access-control-allow-headers"), "x-wt-key") {
		t.Errorf("preflight = %d", w.Code)
	}
	// The shared listener never serves the app or its API, and never reaches the home network.
	for _, p := range []string{"/sp/share", "/index.html", "/sp/ping"} {
		if w := do(shared, "GET", p, map[string]string{"x-wt-key": on.Key, "x-wt-app": "1"}, ""); w.Code != 404 {
			t.Errorf("shared %s = %d, want 404", p, w.Code)
		}
	}
	allowLan = true
	if w := do(shared, "GET", "/?url="+url.QueryEscape("http://192.168.1.1/"), map[string]string{"x-wt-key": on.Key}, ""); w.Code != 400 {
		t.Errorf("shared proxy to a private address = %d, want 400", w.Code)
	}
	allowLan = false

	// A new key replaces the old one; the state survives a restart; off keeps the key but stops answering.
	rot := shareCall(t, app, "PUT", `{"rotate":true}`)
	if !rot.Enabled || rot.Key == on.Key || len(rot.Key) != 48 {
		t.Errorf("rotate = %+v", rot)
	}
	if w := do(shared, "GET", "/ping", map[string]string{"x-wt-key": on.Key}, ""); w.Code != 401 {
		t.Errorf("old key after rotate = %d", w.Code)
	}
	again := loadShare(share.file)
	if e, k := again.get(); !e || k != rot.Key {
		t.Errorf("reloaded = %v %q", e, k)
	}
	if st, _ := os.Stat(share.file); st.Mode().Perm() != 0o600 {
		t.Errorf("share.json mode = %v", st.Mode().Perm())
	}
	if off := shareCall(t, app, "PUT", `{"enabled":false}`); off.Enabled || off.Key != "" {
		t.Errorf("off = %+v", off)
	}
	if w := do(shared, "GET", "/ping", map[string]string{"x-wt-key": rot.Key}, ""); w.Code != 403 {
		t.Errorf("shared ping after off = %d", w.Code)
	}
	if w := do(app, "PUT", "/sp/share", fromApp, "{"); w.Code != 400 {
		t.Errorf("bad JSON = %d", w.Code)
	}
	if w := do(app, "DELETE", "/sp/share", fromApp, ""); w.Code != 405 {
		t.Errorf("DELETE = %d", w.Code)
	}
}
