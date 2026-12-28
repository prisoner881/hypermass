// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

// Canned answers in the form documented for https://mcp.grep.app. Whether
// each one marks the domain is covered in lookup_mark_test.go.
const (
	grepAppJSON = `{"result":{"content":[` +
		`{"type":"text","text":"Repository: example/one\nPath: AUTHORS\nURL: https://github.com/example/one\nLicense: MIT\n\nSnippets:\n--- Snippet 1 (Line 3) ---\nAlice <alice@example.com>\nBob <bob.b@example.com>\n"},` +
		`{"type":"text","text":"Repository: example/two\nPath: README\n\nSnippets:\n--- Snippet 1 (Line 9) ---\nalice@example.com, eve@examplescom.net\n"}` +
		`]},"jsonrpc":"2.0","id":1}`
	grepAppStream        = "event: message\ndata: " + grepAppJSON + "\n\n"
	grepAppEmpty         = "event: message\ndata: " + `{"result":{"content":[]},"jsonrpc":"2.0","id":1}` + "\n\n"
	grepAppNoMatches     = "event: message\ndata: " + `{"result":{"content":[{"type":"text","text":"No results found for your query."}],"isError":false},"jsonrpc":"2.0","id":1}` + "\n\n"
	grepAppRateLimit     = "event: message\ndata: " + `{"result":{"content":[{"type":"text","text":"Unexpected token 'T', \"Too Many R\"... is not valid JSON"}],"isError":true},"jsonrpc":"2.0","id":1}` + "\n\n"
	grepAppToolError     = "event: message\ndata: " + `{"result":{"content":[{"type":"text","text":"search failed for alice@example.com"}],"isError":true},"jsonrpc":"2.0","id":1}` + "\n\n"
	grepAppTopLevelError = "event: message\ndata: " + `{"error":{"code":-32603,"message":"Internal error"},"jsonrpc":"2.0","id":1}` + "\n\n"
)

// newTestGrepApp returns the plugin without its real waiting times.
func newTestGrepApp() *grepApp {
	p := NewGrepApp().(*grepApp)
	p.log = discardLog()
	p.rlimit = rate.NewLimiter(rate.Inf, 1)
	p.rateLimitWait = time.Millisecond
	p.timeoutWait = time.Millisecond
	return p
}

func TestGrepAppRequest(t *testing.T) {
	p := newTestGrepApp()
	e, ft := newMarkTestEvent(t, ok200(grepAppStream))
	if err := p.check(e); err != nil {
		t.Fatalf("check returned an error: %v", err)
	}

	// One request per domain: the interface has no paging.
	if ft.calls != 1 {
		t.Errorf("made %d requests, want 1", ft.calls)
	}
	if ft.last.Method != http.MethodPost || ft.last.URL.String() != "https://mcp.grep.app/" {
		t.Errorf("request = %s %s", ft.last.Method, ft.last.URL)
	}
	for k, want := range map[string]string{
		"Content-Type":         "application/json",
		"Accept":               "application/json, text/event-stream",
		"MCP-Protocol-Version": "2025-03-26",
		// Not the browser-style default of internal/net/http.
		"User-Agent": "OWASP-Amass/5 (+https://github.com/owasp-amass/amass)",
	} {
		if got := ft.last.Header.Values(k); len(got) != 1 || got[0] != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}

	raw, err := io.ReadAll(ft.last.Body)
	if err != nil {
		t.Fatalf("failed to read the request body: %v", err)
	}
	want := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"searchGitHub",` +
		`"arguments":{"query":"[a-zA-Z0-9._-]+@example\\.com","useRegexp":true}}}`
	if string(raw) != want || !json.Valid(raw) {
		t.Errorf("body = %s\nwant   %s", raw, want)
	}
}

// The dots of the domain are literal in the local match too: the canned
// answer also holds eve@examplescom.net, of which an unescaped pattern
// would store eve@examplescom.
func TestGrepAppStoresEmails(t *testing.T) {
	for name, body := range map[string]string{"event stream": grepAppStream, "plain JSON": grepAppJSON} {
		t.Run(name, func(t *testing.T) {
			e, _ := newMarkTestEvent(t, ok200(body))
			if err := newTestGrepApp().check(e); err != nil {
				t.Fatalf("check returned an error: %v", err)
			}
			for email, want := range map[string]bool{
				"alice@example.com": true,
				"bob.b@example.com": true,
				"eve@examplescom":   false,
			} {
				if got := storedEmail(t, e, email); got != want {
					t.Errorf("%s stored = %v, want %v", email, got, want)
				}
			}
		})
	}
}

func TestGrepAppRetries(t *testing.T) {
	for _, c := range []struct {
		name      string
		resp      fakeResp
		wantCalls int
	}{
		{"rate limit", ok200(grepAppRateLimit), 2},
		{"HTTP 429", fail(429), 2},
		{"HTTP 504", fail(504), 2},
		// The text of a failure is not a result, even with an address in it.
		{"tool error", ok200(grepAppToolError), 1},
		{"top-level error", ok200(grepAppTopLevelError), 1},
		{"server error", fail(500), 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, ft := newMarkTestEvent(t, c.resp)
			if err := newTestGrepApp().check(e); err != nil {
				t.Fatalf("check returned an error: %v", err)
			}
			if ft.calls != c.wantCalls {
				t.Errorf("made %d requests, want %d", ft.calls, c.wantCalls)
			}
			if storedEmail(t, e, "alice@example.com") {
				t.Error("an address was stored after a failure")
			}
		})
	}
}

// A rate-limit answer holds back the next search for the whole wait, and
// the end of the session cuts the wait short.
func TestGrepAppRateLimitPause(t *testing.T) {
	p := newTestGrepApp()
	p.rateLimitWait = 50 * time.Millisecond
	e, ft := newMarkTestEvent(t, ok200(grepAppRateLimit), ok200(grepAppStream))
	start := time.Now()
	if err := p.check(e); err != nil {
		t.Fatalf("check returned an error: %v", err)
	}
	if took := time.Since(start); took < p.rateLimitWait || ft.calls != 2 {
		t.Errorf("made %d requests in %s, want 2 at least %s apart", ft.calls, took, p.rateLimitWait)
	}

	p.pausedUntil = time.Now().Add(time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.wait(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("wait returned %v, want the context's error", err)
	}
}

// A 504 is retried after its own short wait.
func TestGrepAppTimeoutWait(t *testing.T) {
	p := newTestGrepApp()
	p.timeoutWait = 50 * time.Millisecond
	e, ft := newMarkTestEvent(t, fail(504), ok200(grepAppStream))
	start := time.Now()
	if err := p.check(e); err != nil {
		t.Fatalf("check returned an error: %v", err)
	}
	if took := time.Since(start); took < p.timeoutWait || ft.calls != 2 {
		t.Errorf("made %d requests in %s, want 2 at least %s apart", ft.calls, took, p.timeoutWait)
	}
	if !marked(e, p.source) || !storedEmail(t, e, "alice@example.com") {
		t.Error("the answer to the second request was not used")
	}
}

// redirectTransport sends every request to a test server.
type redirectTransport struct {
	host string
	base http.RoundTripper
}

func (r redirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Scheme, req.URL.Host = "http", r.host
	return r.base.RoundTrip(req)
}

// The session's client gives up on a slow search at about the moment the
// 504 would arrive. That counts as the same failure.
func TestGrepAppRetriesClientTimeout(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			<-release
			return
		}
		_, _ = io.WriteString(w, grepAppStream)
	}))
	defer srv.Close()
	defer close(release)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	p := newTestGrepApp()
	e, _ := newMarkTestEvent(t, fail(500))
	e.Session.Clients().General.Transport = redirectTransport{
		host: u.Host,
		base: &http.Transport{ResponseHeaderTimeout: 500 * time.Millisecond},
	}
	if err := p.check(e); err != nil {
		t.Fatalf("check returned an error: %v", err)
	}
	if n := calls.Load(); n != 2 || !marked(e, p.source) {
		t.Errorf("made %d requests, marked = %v; want 2 and marked", n, marked(e, p.source))
	}
}

func TestGrepAppDefaultPacing(t *testing.T) {
	p := NewGrepApp().(*grepApp)
	if p.rlimit.Limit() > rate.Every(2*time.Second) || p.rlimit.Burst() != 1 {
		t.Errorf("limiter allows %v per second with burst %d", p.rlimit.Limit(), p.rlimit.Burst())
	}
	if p.rateLimitWait != time.Minute {
		t.Errorf("rate-limit wait = %s, want 1m", p.rateLimitWait)
	}
	if p.timeoutWait != 5*time.Second {
		t.Errorf("timeout wait = %s, want 5s", p.timeoutWait)
	}
}

func TestGrepAppAnswerForms(t *testing.T) {
	for name, body := range map[string]string{
		"CRLF lines":           "event: message\r\ndata: {\"result\":{\"content\":[{\"text\":\"x\"}]}}\r\n\r\n",
		"no space after colon": "data:{\"result\":{\"content\":[{\"text\":\"x\"}]}}",
		"data on two lines":    "data: {\"result\":\ndata: {\"content\":[{\"text\":\"x\"}]}}\n\n",
		"notification first":   "data: {\"method\":\"notifications/message\"}\n\ndata: {\"result\":{\"content\":[{\"text\":\"x\"}]}}\n\n",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := parseGrepAppAnswer(body)
			if err != nil || !slices.Equal(got, []string{"x"}) {
				t.Errorf("got %q, %v", got, err)
			}
		})
	}
}
