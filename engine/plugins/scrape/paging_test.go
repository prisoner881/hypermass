// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scrape

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"golang.org/x/time/rate"
)

// siteTransport answers by URL path, as the real sites do, and records the
// paths asked for. A path that is not listed gets the fallback.
type siteTransport struct {
	pages    map[string]fakeResp
	fallback fakeResp
	location string // sent with 3xx answers
	paths    []string
}

func (s *siteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	s.paths = append(s.paths, req.URL.Path)
	r, ok := s.pages[req.URL.Path]
	if !ok {
		r = s.fallback
	}
	resp, err := (&fakeTransport{resps: []fakeResp{r}}).RoundTrip(req)
	if err == nil && r.status >= 300 && r.status < 400 {
		resp.Header.Set("Location", s.location)
	}
	return resp, err
}

func newSiteTestEvent(t *testing.T, st *siteTransport) *et.Event {
	t.Helper()
	e, _ := newMarkTestEvent(t, fakeResp{500, "unused"})
	e.Session.Clients().General.Transport = st
	return e
}

func stored(t *testing.T, e *et.Event, name string) bool {
	t.Helper()
	found, err := e.Session.DB().FindEntitiesByContent(context.Background(), oam.FQDN, time.Time{}, 1,
		dbt.ContentFilters{"name": name})
	return err == nil && len(found) > 0
}

func newTestSiteDossier() *siteDossier {
	p := NewSiteDossier().(*siteDossier)
	p.log = discardLog()
	p.rlimit = rate.NewLimiter(rate.Inf, 1)
	return p
}

// sdPage is a page with one name, linking to the page at offset next.
func sdPage(host string, next int) fakeResp {
	body := fmt.Sprintf(`<li><a href="/site/%s">http://%s/</a>`, host, host)
	if next > 0 {
		body += fmt.Sprintf(`<a href="/parentdomain/example.com/%d">Show next 100 items</a>`, next)
	}
	return fakeResp{200, body}
}

func TestSiteDossierPages(t *testing.T) {
	const base = "/parentdomain/example.com"
	forbidden := fakeResp{403, "forbidden"}

	cases := []struct {
		name       string
		pages      map[string]fakeResp
		fallback   fakeResp
		wantPaths  []string
		wantStored []string
		wantMarked bool
	}{
		{"one page", map[string]fakeResp{base: sdPage("a.example.com", 0)}, forbidden,
			[]string{base}, []string{"a.example.com"}, true},
		{"three pages", map[string]fakeResp{
			base:          sdPage("a.example.com", 101),
			base + "/101": sdPage("b.example.com", 201),
			base + "/201": sdPage("c.example.com", 0),
		}, forbidden, []string{base, base + "/101", base + "/201"},
			[]string{"a.example.com", "b.example.com", "c.example.com"}, true},
		{"a later page fails", map[string]fakeResp{base: sdPage("a.example.com", 101)}, forbidden,
			[]string{base, base + "/101"}, []string{"a.example.com"}, false},
		{"unknown domain", nil, fakeResp{404, "not found"}, []string{base}, nil, true},
		{"blocked", nil, forbidden, []string{base}, nil, false},
		{"200 without the domain's names", nil, fakeResp{200, "<p>www.sitedossier.com: wait</p>"},
			[]string{base}, nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := newTestSiteDossier()
			st := &siteTransport{pages: c.pages, fallback: c.fallback}
			e := newSiteTestEvent(t, st)
			if err := p.check(e); err != nil {
				t.Fatalf("check returned an error: %v", err)
			}
			if !slices.Equal(st.paths, c.wantPaths) {
				t.Errorf("requested %v, want %v", st.paths, c.wantPaths)
			}
			for _, n := range c.wantStored {
				if !stored(t, e, n) {
					t.Errorf("%s was not stored", n)
				}
			}
			if got := marked(e, p.source); got != c.wantMarked {
				t.Errorf("marked = %v, want %v", got, c.wantMarked)
			}
		})
	}
}

func TestSiteDossierStopsAtPageLimit(t *testing.T) {
	const base = "/parentdomain/example.com"
	pages := map[string]fakeResp{base: sdPage("a.example.com", 101)}
	for n := 101; n < 5000; n += 100 {
		pages[fmt.Sprintf("%s/%d", base, n)] = sdPage("a.example.com", n+100)
	}
	p := newTestSiteDossier()
	st := &siteTransport{pages: pages, fallback: fakeResp{403, "forbidden"}}
	e := newSiteTestEvent(t, st)
	if err := p.check(e); err != nil {
		t.Fatalf("check returned an error: %v", err)
	}
	if len(st.paths) != siteDossierMaxPages {
		t.Errorf("made %d requests, want %d", len(st.paths), siteDossierMaxPages)
	}
	if !marked(e, p.source) {
		t.Error("not marked at the page limit: every session would fetch the same pages again")
	}
}

func TestSiteDossierKeepsRequestedDelay(t *testing.T) {
	p := NewSiteDossier().(*siteDossier)
	if got, want := p.rlimit.Limit(), rate.Every(time.Minute); got != want || p.rlimit.Burst() != 1 {
		t.Errorf("limit = %v burst %d, want %v burst 1", got, p.rlimit.Burst(), want)
	}
}

// The General client gives up on the response headers long before a queued
// request gets its turn; the copy must wait and must not change the original.
func TestPatientClientWaitsForSlowHeaders(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
	}))
	defer ts.Close()

	tr := &http.Transport{ResponseHeaderTimeout: 50 * time.Millisecond, DisableKeepAlives: true}
	general := &http.Client{Transport: tr, Timeout: 100 * time.Millisecond}

	resp, err := patientClient(general, 10*time.Second).Get(ts.URL)
	if err != nil {
		t.Fatalf("the patient client gave up: %v", err)
	}
	_ = resp.Body.Close()
	if resp, err := general.Get(ts.URL); err == nil {
		_ = resp.Body.Close()
		t.Error("the general client's timeouts were changed")
	}
}

func TestDNSHistoryMarkedOnlyWhenSiteAnswered(t *testing.T) {
	const base = "/subdomains/1/example.com"
	home := fakeResp{200, "We are currently taking a hiatus. We plan to be back online soon"}
	moved := fakeResp{301, "moved"}

	cases := []struct {
		name       string
		pages      map[string]fakeResp
		fallback   fakeResp
		location   string
		wantStored string
		wantMarked bool
	}{
		{"hiatus", map[string]fakeResp{"/": home}, moved, "https://dnshistory.org/", "", false},
		{"hiatus, no path", map[string]fakeResp{"": home, "/": home}, moved, "https://dnshistory.org", "", false},
		{"other redirect", map[string]fakeResp{base: moved, "/new": {200, "<p>none</p>"}},
			fakeResp{404, "gone"}, "https://dnshistory.org/new", "", true},
		{"names, then past the end", map[string]fakeResp{base: {200, "<a>www.example.com</a>"}},
			fakeResp{404, "gone"}, "", "www.example.com", true},
		{"names, then a failure", map[string]fakeResp{base: {200, "<a>www.example.com</a>"}},
			fakeResp{503, "busy"}, "", "www.example.com", false},
		{"no names", nil, fakeResp{200, "<p>none</p>"}, "", "", true},
		{"blocked", nil, fakeResp{403, "denied"}, "", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := NewDNSHistory().(*dnsHistory)
			p.log = discardLog()
			p.rlimit = rate.NewLimiter(rate.Inf, 1)
			st := &siteTransport{pages: c.pages, fallback: c.fallback, location: c.location}
			e := newSiteTestEvent(t, st)
			if err := p.check(e); err != nil {
				t.Fatalf("check returned an error: %v", err)
			}
			if c.wantStored != "" && !stored(t, e, c.wantStored) {
				t.Errorf("%s was not stored", c.wantStored)
			}
			if got := marked(e, p.source); got != c.wantMarked {
				t.Errorf("marked = %v, want %v (requests: %s)", got, c.wantMarked, strings.Join(st.paths, " "))
			}
		})
	}
}
