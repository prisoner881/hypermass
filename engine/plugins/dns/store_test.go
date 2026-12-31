// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// busyDB is a database shared with many enumerations: every write takes
// waited of its caller's time, without the test having to wait, so a write
// whose deadline is nearer than the time used up so far fails.
type busyDB struct {
	repository.Repository
	waited time.Duration               // per write
	used   map[time.Time]time.Duration // per deadline
	broken string                      // records holding this text fail
}

func (b *busyDB) wait(ctx context.Context, what string) error {
	if b.broken != "" && strings.Contains(what, b.broken) {
		return errors.New("simulated database failure")
	}
	d, ok := ctx.Deadline()
	if !ok {
		return nil
	}
	b.used[d] += b.waited
	if b.used[d] > time.Until(d)+time.Second {
		return context.DeadlineExceeded
	}
	return nil
}

func (b *busyDB) CreateAsset(ctx context.Context, a oam.Asset) (*dbt.Entity, error) {
	if err := b.wait(ctx, a.Key()); err != nil {
		return nil, err
	}
	return b.Repository.CreateAsset(ctx, a)
}

func (b *busyDB) CreateEdge(ctx context.Context, e *dbt.Edge) (*dbt.Edge, error) {
	if err := b.wait(ctx, ""); err != nil {
		return nil, err
	}
	return b.Repository.CreateEdge(ctx, e)
}

func (b *busyDB) CreateEntityProperty(ctx context.Context, ent *dbt.Entity, p oam.Property) (*dbt.EntityTag, error) {
	if err := b.wait(ctx, p.Value()); err != nil {
		return nil, err
	}
	return b.Repository.CreateEntityProperty(ctx, ent, p)
}

func newBusyTest(t *testing.T, waited time.Duration) (*reverseTest, *busyDB, *dnsPlugin) {
	rt := newReverseTest(t)
	db := &busyDB{Repository: rt.sess.db, waited: waited, used: make(map[time.Time]time.Duration)}
	rt.sess.db = db
	return rt, db, NewDNS().(*dnsPlugin)
}

func records(t *testing.T, format string, n int) []dns.RR {
	t.Helper()
	var rr []dns.RR
	for i := range n {
		r, err := dns.NewRR(fmt.Sprintf(format, i))
		if err != nil {
			t.Fatal(err)
		}
		rr = append(rr, r)
	}
	return rr
}

func (rt *reverseTest) stored(from *dbt.Entity) int {
	edges, _ := rt.sess.db.OutgoingEdges(context.Background(), from, time.Time{}, "dns_record")
	return len(edges)
}

func (rt *reverseTest) txts(name *dbt.Entity) int {
	tags, _ := rt.sess.db.FindEntityTags(context.Background(), name, time.Time{}, "dns_record")
	return len(tags)
}

// Every record of an answer is stored while the database is busy and each
// write waits three seconds. One deadline for the answer dropped the rest of
// it as "context deadline exceeded": after 5 seconds for NS and MX records,
// 10 for CNAME and PTR records, 30 for addresses and TXT records.
func TestEveryRecordStoredOnBusyDatabase(t *testing.T) {
	const n = 12
	for _, tc := range []struct {
		handler, format string
		store           func(*et.Event, *dnsPlugin, *dbt.Entity, []dns.RR)
	}{
		{"NS", "example.com. 300 IN NS ns%d.example.net.", func(e *et.Event, p *dnsPlugin, f *dbt.Entity, rr []dns.RR) {
			(&dnsSubs{name: "DNS-Subdomains", plugin: p}).store(e, "example.com", rr)
		}},
		{"MX", "example.com. 300 IN MX 10 mx%d.example.net.", func(e *et.Event, p *dnsPlugin, f *dbt.Entity, rr []dns.RR) {
			(&dnsSubs{name: "DNS-Subdomains", plugin: p}).store(e, "example.com", rr)
		}},
		{"CNAME", "example.com. 300 IN CNAME c%d.example.net.", func(e *et.Event, p *dnsPlugin, f *dbt.Entity, rr []dns.RR) {
			(&dnsCNAME{name: "DNS-CNAME", plugin: p, source: p.source}).store(e, f, rr)
		}},
		{"A", "example.com. 300 IN A 198.51.100.%d", func(e *et.Event, p *dnsPlugin, f *dbt.Entity, rr []dns.RR) {
			(&dnsIP{name: "DNS-IP", plugin: p, source: p.source}).store(e, f, rr)
		}},
		{"PTR", "1.2.0.192.in-addr.arpa. 300 IN PTR h%d.example.com.", func(e *et.Event, p *dnsPlugin, f *dbt.Entity, rr []dns.RR) {
			(&dnsReverse{name: "DNS-Reverse", plugin: p}).store(e, f, rr)
		}},
	} {
		t.Run(tc.handler, func(t *testing.T) {
			rt, _, p := newBusyTest(t, 3*time.Second)
			tc.store(&et.Event{Session: rt.sess, Entity: rt.apex}, p, rt.apex, records(t, tc.format, n))
			if got := rt.stored(rt.apex); got != n {
				t.Errorf("stored %d of %d %s records", got, n, tc.handler)
			}
		})
	}

	t.Run("TXT", func(t *testing.T) {
		rt, _, p := newBusyTest(t, 3*time.Second)
		(&dnsTXT{name: "DNS-TXT", plugin: p, source: p.source}).store(&et.Event{Session: rt.sess, Entity: rt.apex}, rt.apex,
			records(t, `example.com. 300 IN TXT "verification=%d"`, n))
		if got := rt.txts(rt.apex); got != n {
			t.Errorf("stored %d of %d TXT records", got, n)
		}
	})
}

// A TXT lookup whose records were not all stored is not marked as done, so
// the next lookup repeats it; a complete one is marked.
func TestTXTMarkedOnlyWhenStored(t *testing.T) {
	src := &et.Source{Name: "DNS-TXT", Confidence: 100}
	for broken, want := range map[string]bool{"": true, "verification=1": false} {
		rt, db, p := newBusyTest(t, 0)
		db.broken = broken
		(&dnsTXT{name: "DNS-TXT", plugin: p, source: src}).storeAndMark(&et.Event{Session: rt.sess, Entity: rt.apex}, rt.apex,
			records(t, `example.com. 300 IN TXT "verification=%d"`, 3))
		if got := support.AssetMonitoredWithinTTL(rt.sess, rt.apex, src, time.Now().Add(-time.Hour)); got != want {
			t.Errorf("failing record %q: marked = %v, want %v", broken, got, want)
		}
		if got, all := rt.txts(rt.apex), 3; (got == all) != want {
			t.Errorf("failing record %q: %d of %d records stored", broken, got, all)
		}
	}
}

// A database that returns no entity and no error does not crash a handler.
func TestStoreNothingReturned(t *testing.T) {
	rt, _, p := newBusyTest(t, 0)
	rt.sess.db = nothingDB{rt.sess.db}
	e := &et.Event{Session: rt.sess, Entity: rt.apex}
	(&dnsIP{name: "DNS-IP", plugin: p, source: p.source}).store(e, rt.apex, records(t, "example.com. 300 IN A 198.51.100.%d", 2))
	(&dnsSubs{name: "DNS-Subdomains", plugin: p}).store(e, "example.com", records(t, "example.com. 300 IN NS ns%d.example.net.", 2))
}

type nothingDB struct{ repository.Repository }

func (nothingDB) CreateAsset(context.Context, oam.Asset) (*dbt.Entity, error) { return nil, nil }
