// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scrape

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"golang.org/x/time/rate"
)

type ipverseSession struct{ et.Session }

func (ipverseSession) Ctx() context.Context        { return context.Background() }
func (ipverseSession) Log() *slog.Logger           { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
func (ipverseSession) NetSem() et.SessionSemaphone { return freeSem{} }
func (ipverseSession) Clients() *et.SessionHTTPClients {
	return &et.SessionHTTPClients{General: &http.Client{Transport: emptyRecord{}}}
}

type freeSem struct{}

func (freeSem) Acquire()   {}
func (freeSem) Release()   {}
func (freeSem) InUse() int { return 0 }
func (freeSem) Cap() int   { return 1 }

type emptyRecord struct{}

func (emptyRecord) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Status: "200 OK", Header: http.Header{}, Request: r,
		Body: io.NopCloser(strings.NewReader(`{"asn":1,"subnets":{"ipv4":[],"ipv6":[]}}`))}, nil
}

// The registry runs several handlers of one plugin at the same time. An
// unguarded map of the ASes already done crashed the whole engine
// ("fatal error: concurrent map writes"). Run with -race.
func TestIPVerseChecksManyASesAtOnce(t *testing.T) {
	v := NewIPVerse().(*ipverse)
	v.rlimit = rate.NewLimiter(rate.Inf, 1)

	var wg sync.WaitGroup
	for asn := 1; asn <= 200; asn++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e := &et.Event{Session: ipverseSession{}, Entity: &dbt.Entity{Asset: &oamnet.AutonomousSystem{Number: asn}}}
			if err := v.check(e); err != nil {
				t.Errorf("AS%d: %v", asn, err)
			}
		}()
	}
	wg.Wait()

	if len(v.asns) != 200 {
		t.Errorf("%d ASes remembered, want 200", len(v.asns))
	}
}
