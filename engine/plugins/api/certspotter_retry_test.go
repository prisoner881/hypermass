// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/time/rate"
)

func refusedFor(seconds string) fakeResp {
	return fakeResp{status: 429, body: "slow down", header: http.Header{"Retry-After": {seconds}}}
}

func newRetryTest(t *testing.T, resps ...fakeResp) (*certSpotter, *et.Event, *fakeTransport) {
	t.Helper()
	p := NewCertSpotter().(*certSpotter)
	p.log = discardLog()
	p.authLimiter.SetLimit(rate.Inf)
	p.held.minWait = 10 * time.Millisecond
	e, ft := newMarkTestEvent(t, resps...)
	return p, e, ft
}

func (f *fakeTransport) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// heldCount returns how many lookups keep the session's work unfinished.
func heldCount(e *et.Event) int {
	st := e.Session.Stats()
	st.SetWorkItems(0, 0)
	st.RLock()
	defer st.RUnlock()
	return st.WorkItemsTotal
}

func waitUntilReleased(t *testing.T, e *et.Event) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); heldCount(e) != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d lookups still held", heldCount(e))
		}
	}
}

// A refused domain, and one that comes up during the wait, are both answered
// in the same session. check() returns without waiting.
func TestCertSpotterRetriesRefusedDomains(t *testing.T) {
	p, e, ft := newRetryTest(t, refusedFor("1"), ok200(`[]`))
	ent, err := e.Session.DB().CreateAsset(context.Background(), &oamdns.FQDN{Name: "example.net"})
	if err != nil {
		t.Fatal(err)
	}
	second := &et.Event{Name: "example.net", Entity: ent, Meta: &support.FQDNMeta{SLDInScope: true},
		Session: e.Session, Dispatcher: e.Dispatcher}

	start := time.Now()
	for _, ev := range []*et.Event{e, second} {
		if err := p.check(ev); err != nil {
			t.Fatalf("check returned an error: %v", err)
		}
	}
	if d := time.Since(start); d > 800*time.Millisecond {
		t.Errorf("check held its pipeline slot for %s", d)
	}
	if got := heldCount(e); got != 2 {
		t.Errorf("%d lookups held, want 2", got)
	}
	if got := ft.count(); got != 1 {
		t.Errorf("made %d requests before the wait was over, want 1", got)
	}

	waitUntilReleased(t, e)
	if !marked(e, p.source) || !marked(second, p.source) {
		t.Errorf("marked = %v and %v, want both", marked(e, p.source), marked(second, p.source))
	}
	if got := ft.count(); got != 3 {
		t.Errorf("made %d requests, want 3", got)
	}
}

// A list cut short by a refusal continues where it stopped, so that pages
// already fetched are not paid for twice.
func TestCertSpotterRetryContinuesTheList(t *testing.T) {
	p, e, ft := newRetryTest(t,
		ok200(`[{"id":"41","dns_names":["www.example.com"]}]`), refusedFor("1"),
		ok200(`[{"id":"42","dns_names":["api.example.com"]}]`), ok200(`[]`))
	if err := p.check(e); err != nil {
		t.Fatalf("check returned an error: %v", err)
	}
	if !storedFQDN(t, e, "www.example.com") {
		t.Error("the name from the page before the refusal was not stored at once")
	}

	waitUntilReleased(t, e)
	if !marked(e, p.source) || !storedFQDN(t, e, "api.example.com") {
		t.Error("the rest of the list was not fetched")
	}
	if got := ft.count(); got != 4 {
		t.Errorf("made %d requests, want 4", got)
	}
	if got := ft.last.URL.Query().Get("after"); got != "42" {
		t.Errorf("last request continued after %q, want 42", got)
	}
}

// Repeated refusals end when the session's waiting time is used up.
func TestCertSpotterStopsWaitingAtTheLimit(t *testing.T) {
	p, e, ft := newRetryTest(t, refusedFor("1"))
	p.held.maxWait = 2500 * time.Millisecond
	if err := p.check(e); err != nil {
		t.Fatalf("check returned an error: %v", err)
	}
	waitUntilReleased(t, e)
	if marked(e, p.source) {
		t.Error("marked although it was never answered")
	}
	if got := ft.count(); got != 3 {
		t.Errorf("made %d requests, want 3: the first and one after each 1 s wait", got)
	}
}

func TestCertSpotterDoesNotHold(t *testing.T) {
	for _, c := range []struct {
		name  string
		resp  fakeResp
		noKey bool
	}{
		{"wait longer than the limit", refusedFor("3600"), false},
		{"no Retry-After", fail(429), false},
		{"other failure", fail(500), false},
		{"no key", refusedFor("1"), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, e, ft := newRetryTest(t, c.resp)
			if c.noKey {
				e.Session.Config().DataSrcConfigs.Datasources = nil
			}
			if err := p.check(e); err != nil {
				t.Fatalf("check returned an error: %v", err)
			}
			if got := heldCount(e); got != 0 {
				t.Errorf("%d lookups held, want none", got)
			}
			if ft.count() != 1 || marked(e, p.source) {
				t.Errorf("requests = %d, marked = %v; want 1 and not marked", ft.count(), marked(e, p.source))
			}
		})
	}
}

// Ending the session ends the wait at once.
func TestCertSpotterStopsWaitingWithTheSession(t *testing.T) {
	p, e, ft := newRetryTest(t, refusedFor("600"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.Session.(*markTestSession).ctx = ctx

	if err := p.check(e); err != nil {
		t.Fatalf("check returned an error: %v", err)
	}
	if got := heldCount(e); got != 1 {
		t.Fatalf("%d lookups held, want 1", got)
	}
	cancel()
	waitUntilReleased(t, e)

	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		p.held.mu.Lock()
		n := len(p.held.sessions)
		p.held.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the ended session is still remembered")
		}
	}
	if got := ft.count(); got != 1 {
		t.Errorf("made %d requests, want 1", got)
	}
}
