// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"log/slog"
	"net/http"
	"sync"
	"testing"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"golang.org/x/time/rate"
)

type handlerRecorder struct {
	et.Registry
	handlers []*et.Handler
}

func (r *handlerRecorder) Log() *slog.Logger { return discardLog() }

func (r *handlerRecorder) RegisterHandler(h *et.Handler) error {
	r.handlers = append(r.handlers, h)
	return nil
}

// crt.sh must not share a position: shared positions handle one domain at a
// time, so every slow lookup would add to the length of the run.
func TestCrtshHasItsOwnStep(t *testing.T) {
	p := NewCrtsh().(*crtsh)
	r := &handlerRecorder{}
	if err := p.Start(r); err != nil {
		t.Fatal(err)
	}
	if len(r.handlers) != 1 || !r.handlers[0].Exclusive || r.handlers[0].MaxInstances != crtshMaxInFlight {
		t.Fatalf("want one exclusive handler with %d instances, got %+v", crtshMaxInFlight, r.handlers)
	}
}

func TestCrtshPacing(t *testing.T) {
	p := NewCrtsh().(*crtsh)
	if got, want := p.rlimit.Limit(), rate.Every(12*time.Second); got != want || p.rlimit.Burst() != 1 {
		t.Errorf("limit = %v burst %d, want %v burst 1", got, p.rlimit.Burst(), want)
	}
}

// blockingTransport holds every request until release is closed.
type blockingTransport struct {
	fakeTransport
	started chan struct{}
	release chan struct{}
}

func (b *blockingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	b.started <- struct{}{}
	<-b.release
	return b.fakeTransport.RoundTrip(req)
}

func TestCrtshLimitsRequestsInFlight(t *testing.T) {
	p := NewCrtsh().(*crtsh)
	p.log = discardLog()
	p.rlimit.SetLimit(rate.Inf)

	const lookups = crtshMaxInFlight + 3
	bt := &blockingTransport{
		fakeTransport: fakeTransport{resps: []fakeResp{ok200(`[]`)}},
		started:       make(chan struct{}, lookups),
		release:       make(chan struct{}),
	}
	e, _ := newMarkTestEvent(t)
	e.Session.(*markTestSession).clients.General.Transport = bt

	var wg sync.WaitGroup
	for range lookups {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = p.query(e, "example.com")
		}()
	}
	for range crtshMaxInFlight {
		select {
		case <-bt.started:
		case <-time.After(5 * time.Second):
			t.Fatal("lookups do not overlap")
		}
	}
	select {
	case <-bt.started:
		t.Errorf("more than %d requests in flight", crtshMaxInFlight)
	case <-time.After(200 * time.Millisecond):
	}
	close(bt.release)
	wg.Wait()
	if bt.calls != lookups {
		t.Errorf("made %d requests, want %d", bt.calls, lookups)
	}
}

// The request must outlast the General client's own time limits.
func TestCrtshWaitsForSlowAnswer(t *testing.T) {
	p := NewCrtsh().(*crtsh)
	p.log = discardLog()
	e, _ := newMarkTestEvent(t)
	st := &slowTransport{fakeTransport{resps: []fakeResp{ok200(`[{"name_value":"www.example.com"}]`)}}}
	c := e.Session.(*markTestSession).clients.General
	c.Transport = st
	c.Timeout = 50 * time.Millisecond
	if err := p.check(e); err != nil {
		t.Fatal(err)
	}
	if !marked(e, p.source) || !storedFQDN(t, e, "www.example.com") {
		t.Error("the slow answer was lost")
	}
	if d, ok := st.last.Context().Deadline(); !ok || time.Until(d) < 90*time.Second {
		t.Errorf("request deadline in %v, want about 2 minutes", time.Until(d))
	}
}

type slowTransport struct{ fakeTransport }

func (s *slowTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	select {
	case <-req.Context().Done():
		return nil, req.Context().Err()
	case <-time.After(300 * time.Millisecond):
		return s.fakeTransport.RoundTrip(req)
	}
}
