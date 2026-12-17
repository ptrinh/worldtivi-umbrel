// World Tivi for a home server (Umbrel): one static binary that serves the web app and its stream proxy.
//
// The app listener (LISTEN, behind the home server's login):
//
//	/                 the web app (WEB_DIR)
//	/sp/?url=…        the stream proxy for the app itself: no key, same origin only
//	/sp/ping          {"ok":true}
//	/sp/share         GET: the shared proxy's state; PUT {"enabled":bool,"rotate":bool}: switch it, or a new key
//
// The shared listener (SHARE_LISTEN): the same proxy for World Tivi in other places (another browser, the hosted web
// app behind your own HTTPS address). It answers 403 until sharing is switched on in the app, and then only with the
// API key. Same protocol as tools/cors-worker and tools/cors-proxy-vps:
//
//	GET|HEAD|POST /?url=<encoded upstream URL>
//	  x-wt-key      the API key
//	  x-wt-h        optional upstream headers as JSON, e.g. {"Referer":"https://site/"}
//	  x-wt-rewrite  "0": don't rewrite HLS playlists (the World Tivi app wraps every URL itself)
//	GET /ping       with the key answers {"ok":true}
//
// Only public http(s) addresses are fetched: the check is made on the IP actually dialled (after DNS), on every hop.
// ALLOW_PRIVATE=1 lets the app listener (never the shared one) also reach private addresses, for sources on the
// home network. TLS is not handled here.
package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	version        = "1"
	maxRedirects   = 5
	headersTimeout = 20 * time.Second
	maxBody        = 1 << 20
	maxPlaylist    = 8 << 20
	expose         = "content-length, content-range, accept-ranges, x-wt-url, x-wt-error"
	appPrefix      = "/sp"
)

var (
	denyIPs []netip.Addr
	sem     chan struct{}
	debug   bool // DEBUG=1: one log line per upstream answer (host, path, status, header names; never the query)
	// strict fetches public addresses only; lan (ALLOW_PRIVATE=1, the app listener) also private ones.
	strict, lan *http.Client
	allowLan    bool
	share       *shareState
	sharePort   string

	errBlocked  = errors.New("not a public address")
	blockedNets = prefixes("0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4", "2001:db8::/32", "2002::/16")
	global6     = netip.MustParsePrefix("2000::/3")

	headerName  = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	headerDeny  = regexp.MustCompile(`(?i)^(host|connection|content-length|transfer-encoding|accept-encoding|upgrade|te|trailer|keep-alive|proxy-.*|cf-.*|x-forwarded-.*|x-real-ip|forwarded|x-wt-.*)$`)
	localName   = regexp.MustCompile(`(^|\.)(localhost|local|internal|lan|home\.arpa)$`)
	numericHost = regexp.MustCompile(`(?i)^(\d+|0x[0-9a-f]*)$`)
	uriAttr     = regexp.MustCompile(`URI="([^"]*)"`)
	m3uPath     = regexp.MustCompile(`(?i)\.m3u8?$`)
)

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// public reports whether a is an address on the public internet (not loopback, private, link-local, CGNAT…).
func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range blockedNets {
		if p.Contains(a) {
			return false
		}
	}
	for _, d := range denyIPs {
		if d == a {
			return false
		}
	}
	return a.Is4() || global6.Contains(a)
}

// homeNet reports whether a is public or a private (RFC 1918 / unique local) address: what ALLOW_PRIVATE=1 lets the
// app listener reach. Never loopback (this container), link-local (cloud metadata) or the other special ranges.
func homeNet(a netip.Addr) bool {
	a = a.Unmap()
	if public(a) {
		return true
	}
	if !a.IsValid() || !a.IsPrivate() {
		return false
	}
	for _, d := range denyIPs {
		if d == a {
			return false
		}
	}
	return true
}

// allowedTarget is the cheap check on the URL's text; the dialer checks the resolved IP again. home: private
// addresses and home-network names (tv.local, nas.lan) pass too.
func allowedTarget(raw, selfHost string, home bool) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return nil
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if h == "" || h == strings.ToLower(selfHost) || h == "localhost" || strings.HasSuffix(h, ".localhost") || numericHost.MatchString(h) {
		return nil
	}
	if !home && localName.MatchString(h) {
		return nil
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if home && !homeNet(ip) || !home && !public(ip) {
			return nil
		}
	}
	return u
}

// upstreamHeaders reads x-wt-h: plain strings, no hop-by-hop, host or forwarding headers. ok=false: bad JSON.
func upstreamHeaders(raw string) (http.Header, bool) {
	out := http.Header{}
	if raw == "" {
		return out, true
	}
	var o map[string]any
	if json.Unmarshal([]byte(raw), &o) != nil || o == nil {
		return nil, false
	}
	for k, v := range o {
		s, isStr := v.(string)
		if !isStr || len(s) > 4096 || !headerName.MatchString(k) || headerDeny.MatchString(k) || strings.ContainsAny(s, "\r\n") {
			continue
		}
		out.Set(k, s)
	}
	return out, true
}

func isPlaylist(contentType string, u *url.URL) bool {
	t := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	if strings.Contains(t, "mpegurl") {
		return true
	}
	if strings.HasPrefix(t, "video/") || strings.HasPrefix(t, "audio/") || strings.HasPrefix(t, "image/") {
		return false
	}
	return m3uPath.MatchString(u.Path)
}

// rewritePlaylist turns every URI of an HLS playlist (lines and URI="…" attributes) into an absolute URL through via.
func rewritePlaylist(text string, base *url.URL, via func(string) string) string {
	abs := func(s string) (string, bool) {
		r, err := base.Parse(strings.TrimSpace(s))
		if err != nil || (r.Scheme != "http" && r.Scheme != "https") {
			return "", false
		}
		return r.String(), true
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "#") {
			lines[i] = uriAttr.ReplaceAllStringFunc(line, func(m string) string {
				if a, ok := abs(uriAttr.FindStringSubmatch(m)[1]); ok {
					return `URI="` + via(a) + `"`
				}
				return m
			})
		} else if a, ok := abs(t); ok {
			lines[i] = via(a)
		}
	}
	return strings.Join(lines, "\n")
}

// ---- the shared proxy's switch and key (DATA_DIR/share.json) ----

type shareState struct {
	mu      sync.Mutex
	file    string
	Enabled bool   `json:"enabled"`
	Key     string `json:"key"`
}

func newKey() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		log.Fatal("no random source for the API key")
	}
	return hex.EncodeToString(b)
}

func loadShare(file string) *shareState {
	s := &shareState{file: file}
	if b, err := os.ReadFile(file); err == nil {
		_ = json.Unmarshal(b, s)
	}
	if len(s.Key) < 32 {
		s.Key, s.Enabled = "", false
	}
	return s
}

// set switches sharing (nil: as it is) and, with rotate or when there is no key yet, makes a new key.
func (s *shareState) set(enabled *bool, rotate bool) (bool, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if enabled != nil {
		s.Enabled = *enabled
	}
	if s.Enabled && (rotate || s.Key == "") {
		s.Key = newKey()
	}
	b, _ := json.Marshal(struct {
		Enabled bool   `json:"enabled"`
		Key     string `json:"key"`
	}{s.Enabled, s.Key})
	tmp := s.file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return s.Enabled, s.Key, err
	}
	return s.Enabled, s.Key, os.Rename(tmp, s.file)
}

func (s *shareState) get() (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Enabled, s.Key
}

// ---- answers ----

func base(h http.Header, allow string) {
	h.Set("cache-control", "no-store")
	h.Set("referrer-policy", "no-referrer")
	h.Set("x-content-type-options", "nosniff")
	h.Set("content-security-policy", "default-src 'none'; sandbox")
	h.Set("vary", "origin")
	if allow != "" {
		h.Set("access-control-allow-origin", allow)
		h.Set("access-control-expose-headers", expose)
	}
}

func fail(w http.ResponseWriter, allow string, status int, msg string) {
	failKind(w, allow, status, "1", msg)
}

// failKind: x-wt-error says the proxy itself refused or failed (not the upstream's own answer). Its value is "1", or
// why the upstream could not be reached ("dns", "timeout"): a browser can't tell those apart, so the app shows it.
func failKind(w http.ResponseWriter, allow string, status int, kind, msg string) {
	base(w.Header(), allow)
	w.Header().Set("content-type", "application/json; charset=utf-8")
	w.Header().Set("x-wt-error", kind)
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func pong(w http.ResponseWriter, allow string) {
	base(w.Header(), allow)
	w.Header().Set("content-type", "application/json")
	io.WriteString(w, `{"ok":true,"version":"`+version+`"}`)
}

func hostOnly(hostport string) string {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	return h
}

// sameOrigin: the request comes from the app's own page. A browser sends Sec-Fetch-Site on every request; the
// x-wt-app header can't be added by another site without a preflight, which this listener never answers.
func sameOrigin(req *http.Request) bool {
	if req.Header.Get("x-wt-app") != "1" {
		return false
	}
	s := req.Header.Get("sec-fetch-site")
	return s == "" || s == "same-origin"
}

// ---- the app listener ----

func appHandler(web http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		p := req.URL.Path
		if p != appPrefix && !strings.HasPrefix(p, appPrefix+"/") {
			web.ServeHTTP(w, req)
			return
		}
		if !sameOrigin(req) {
			fail(w, "", 403, "only the World Tivi app on this address may use this")
			return
		}
		switch strings.TrimPrefix(p, appPrefix) {
		case "/ping":
			pong(w, "")
		case "/share":
			shareAPI(w, req)
		case "", "/":
			client := strict
			if allowLan {
				client = lan
			}
			proxy(w, req, "", client, allowLan, func(a string) string { return appPrefix + "/?url=" + url.QueryEscape(a) })
		default:
			fail(w, "", 404, "not found")
		}
	})
}

func shareAPI(w http.ResponseWriter, req *http.Request) {
	enabled, key := share.get()
	switch req.Method {
	case http.MethodGet:
	case http.MethodPut:
		var in struct {
			Enabled *bool `json:"enabled"`
			Rotate  bool  `json:"rotate"`
		}
		if json.NewDecoder(io.LimitReader(req.Body, 4096)).Decode(&in) != nil {
			fail(w, "", 400, "bad JSON")
			return
		}
		var err error
		if enabled, key, err = share.set(in.Enabled, in.Rotate); err != nil {
			fail(w, "", 500, "couldn't save the setting")
			return
		}
	default:
		fail(w, "", 405, "GET or PUT")
		return
	}
	base(w.Header(), "")
	w.Header().Set("content-type", "application/json")
	out := map[string]any{"enabled": enabled, "port": sharePort}
	if enabled {
		out["key"] = key
	}
	json.NewEncoder(w).Encode(out)
}

// static serves the web app: hashed assets are cached for good, everything else is checked on every load.
func static(dir string) http.Handler {
	root := os.DirFS(dir)
	files := http.FileServerFS(root)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		h := w.Header()
		h.Set("x-content-type-options", "nosniff")
		h.Set("referrer-policy", "no-referrer")
		h.Set("x-frame-options", "SAMEORIGIN")
		name := strings.TrimPrefix(path.Clean("/"+req.URL.Path), "/")
		if name == "" {
			name = "index.html"
		}
		if st, err := fs.Stat(root, name); err != nil || st.IsDir() {
			http.NotFound(w, req)
			return
		}
		if strings.HasPrefix(name, "web-assets/") {
			h.Set("cache-control", "public, max-age=31536000, immutable")
		} else {
			h.Set("cache-control", "no-cache")
		}
		files.ServeHTTP(w, req)
	})
}

// ---- the shared listener ----

func sharedHandler(w http.ResponseWriter, req *http.Request) {
	origin := req.Header.Get("origin")
	enabled, key := share.get()
	if req.Method == http.MethodOptions {
		// The preflight carries no key. Any page may ask: the key is what protects the proxy.
		h := w.Header()
		h.Set("vary", "origin")
		if !enabled || origin == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		h.Set("access-control-allow-origin", origin)
		h.Set("access-control-allow-methods", "GET, HEAD, POST, OPTIONS")
		h.Set("access-control-allow-headers", "x-wt-key, x-wt-h, x-wt-rewrite, range, content-type, accept")
		h.Set("access-control-max-age", "86400")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !enabled {
		fail(w, "", 403, "sharing is off (World Tivi ▸ Settings ▸ Network ▸ Stream proxy)")
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.Header.Get("x-wt-key")), []byte(key)) != 1 {
		fail(w, origin, 401, "wrong or missing API key")
		return
	}
	if req.URL.Path == "/ping" {
		pong(w, origin)
		return
	}
	if req.URL.Path != "/" {
		fail(w, origin, 404, "not found")
		return
	}
	scheme := "http"
	if req.Header.Get("x-forwarded-proto") == "https" {
		scheme = "https"
	}
	self := scheme + "://" + req.Host
	proxy(w, req, origin, strict, false, func(a string) string { return self + "/?url=" + url.QueryEscape(a) })
}

// ---- one proxied request ----

func proxy(w http.ResponseWriter, req *http.Request, allow string, client *http.Client, home bool, via func(string) string) {
	method := req.Method
	if method != "GET" && method != "HEAD" && method != "POST" {
		fail(w, allow, 405, "GET, HEAD or POST")
		return
	}
	notAllowed := "url= is not a public http(s) URL"
	selfHost := hostOnly(req.Host)
	target := allowedTarget(req.URL.Query().Get("url"), selfHost, home)
	if target == nil {
		fail(w, allow, 400, notAllowed)
		return
	}
	headers, ok := upstreamHeaders(req.Header.Get("x-wt-h"))
	if !ok {
		fail(w, allow, 400, "bad x-wt-h (JSON object of strings)")
		return
	}
	for _, h := range []string{"range", "accept", "content-type"} {
		if v := req.Header.Get(h); v != "" && headers.Get(h) == "" {
			headers.Set(h, v)
		}
	}
	var body []byte
	if method == "POST" {
		body, _ = io.ReadAll(io.LimitReader(req.Body, maxBody+1))
		if len(body) > maxBody {
			fail(w, allow, 413, "request body over 1 MB")
			return
		}
	}

	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	default:
		fail(w, allow, 503, "too many streams at once")
		return
	}

	for hop := 0; ; hop++ {
		var rd io.Reader
		if body != nil {
			rd = strings.NewReader(string(body))
		}
		up, _ := http.NewRequestWithContext(req.Context(), method, target.String(), rd)
		up.Header = headers.Clone()
		if up.Header.Get("user-agent") == "" {
			up.Header.Set("user-agent", "") // no Go default UA
		}
		r, err := client.Do(up)
		if err != nil {
			kind, msg := "1", "upstream unreachable"
			var ne net.Error
			var de *net.DNSError
			if errors.Is(err, errBlocked) {
				fail(w, allow, 400, notAllowed)
				return
			} else if errors.As(err, &de) && de.IsNotFound {
				kind, msg = "dns", "host not found"
			} else if errors.As(err, &ne) && ne.Timeout() {
				kind, msg = "timeout", "upstream timed out"
			}
			failKind(w, allow, 502, kind, msg)
			return
		}
		if loc := r.Header.Get("location"); r.StatusCode >= 300 && r.StatusCode < 400 && loc != "" {
			r.Body.Close()
			if hop >= maxRedirects {
				fail(w, allow, 508, "too many redirects")
				return
			}
			nu, err := target.Parse(loc)
			var next *url.URL
			if err == nil {
				next = allowedTarget(nu.String(), selfHost, home)
			}
			if next == nil {
				fail(w, allow, 400, "redirect to a URL that is not public http(s)")
				return
			}
			if r.StatusCode <= 303 && method == "POST" {
				method, body = "GET", nil
			}
			if next.Host != target.Host {
				headers.Del("cookie")
				headers.Del("authorization")
			}
			target = next
			continue
		}
		defer r.Body.Close()
		if debug {
			names := make([]string, 0, len(headers))
			for k := range headers {
				names = append(names, k)
			}
			log.Printf("%s %s%s -> %d (hop %d, sent %v, type %q)", method, target.Host, target.Path, r.StatusCode, hop, names, r.Header.Get("content-type"))
		}

		out := w.Header()
		base(out, allow)
		ct := r.Header.Get("content-type")
		if ct != "" {
			out.Set("content-type", ct)
		}
		out.Set("x-wt-url", target.String())
		for _, h := range []string{"content-range", "accept-ranges", "last-modified", "etag"} {
			if v := r.Header.Get(h); v != "" {
				out.Set(h, v)
			}
		}
		if method == "HEAD" || r.StatusCode == 204 || r.StatusCode == 205 || r.StatusCode == 304 {
			w.WriteHeader(r.StatusCode)
			return
		}
		// x-wt-rewrite: 0 — the client wraps every URL itself (the World Tivi app); others get the playlist rewritten.
		if req.Header.Get("x-wt-rewrite") != "0" && r.StatusCode/100 == 2 && isPlaylist(ct, target) && r.Header.Get("content-range") == "" && r.ContentLength <= maxPlaylist {
			text, _ := io.ReadAll(io.LimitReader(r.Body, maxPlaylist))
			s := string(text)
			if strings.HasPrefix(strings.TrimSpace(s), "#EXTM3U") {
				s = rewritePlaylist(s, target, via)
			}
			w.WriteHeader(r.StatusCode)
			io.WriteString(w, s)
			return
		}
		if r.ContentLength >= 0 {
			out.Set("content-length", strconv.FormatInt(r.ContentLength, 10))
		}
		w.WriteHeader(r.StatusCode)
		stream(w, r.Body)
		return
	}
}

// stream copies a body as it arrives (a live MPEG-TS is never buffered) with one small buffer per stream.
func stream(w http.ResponseWriter, body io.Reader) {
	fl, _ := w.(http.Flusher)
	buf := make([]byte, 32<<10)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// newClient fetches only addresses ok allows; the address checked is the IP being dialled, after DNS, so a name
// that resolves somewhere else stops here.
func newClient(ok func(netip.Addr) bool) *http.Client {
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !ok(ap.Addr()) {
				return errBlocked
			}
			return nil
		},
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           func(ctx context.Context, nw, addr string) (net.Conn, error) { return dialer.DialContext(ctx, nw, addr) },
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: headersTimeout,
			DisableCompression:    true,
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func server(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          log.New(io.Discard, "", 0), // request errors may carry stream URLs with tokens
	}
}

func main() {
	// `worldtivi-server health`: the container's healthcheck (the image has no shell or curl).
	if len(os.Args) > 1 && os.Args[1] == "health" {
		port := env("LISTEN", ":8080")
		port = port[strings.LastIndex(port, ":")+1:]
		req, _ := http.NewRequest("GET", "http://127.0.0.1:"+port+appPrefix+"/ping", nil)
		req.Header.Set("x-wt-app", "1")
		r, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
		if err != nil || r.StatusCode != 200 {
			os.Exit(1)
		}
		return
	}
	for _, s := range strings.Split(os.Getenv("DENY_IPS"), ",") {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			denyIPs = append(denyIPs, a)
		}
	}
	debug = os.Getenv("DEBUG") == "1"
	allowLan = os.Getenv("ALLOW_PRIVATE") == "1"
	n, _ := strconv.Atoi(env("MAX_STREAMS", "16"))
	if n < 1 {
		n = 16
	}
	sem = make(chan struct{}, n)
	strict, lan = newClient(public), newClient(homeNet)

	data := env("DATA_DIR", "/data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		log.Fatalf("DATA_DIR %s: %v", data, err)
	}
	share = loadShare(filepath.Join(data, "share.json"))
	webDir := env("WEB_DIR", "/web")
	if _, err := os.Stat(filepath.Join(webDir, "index.html")); err != nil {
		log.Fatalf("WEB_DIR %s has no index.html", webDir)
	}
	app := server(env("LISTEN", ":8080"), appHandler(static(webDir)))
	shared := server(env("SHARE_LISTEN", ":8788"), http.HandlerFunc(sharedHandler))
	// The port other devices use to reach the shared listener (the published one), shown in the app.
	sharePort = env("SHARE_PORT", shared.Addr[strings.LastIndex(shared.Addr, ":")+1:])

	enabled, _ := share.get()
	log.Printf("worldtivi-server %s: app on %s, shared proxy on %s (sharing %v, private addresses %v), %d streams", version, app.Addr, shared.Addr, enabled, allowLan, n)
	go func() { log.Fatal(shared.ListenAndServe()) }()
	log.Fatal(app.ListenAndServe())
}
