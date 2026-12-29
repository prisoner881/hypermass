// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package protocol_probes

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository"
	"github.com/owasp-amass/asset-db/repository/postgres"
	dbt "github.com/owasp-amass/asset-db/types"
)

// One query from the scope's names answers for the whole Done list; no chunk
// is asked per IP and nothing is walked.
func TestMissListBatchAsksFromScopeNamesFirst(t *testing.T) {
	called := stubQueries(t, 2, nil, nil)
	var got []int64
	var gotSeeds string
	runScopeNamesQuery = func(_ context.Context, _ *sql.DB, ids []int64, seeds string, _, _ time.Time, limit int) ([]string, error) {
		got, gotSeeds = ids, seeds
		if limit != sweepMaxResubmit {
			t.Errorf("limit = %d, want %d", limit, sweepMaxResubmit)
		}
		return []string{"5"}, nil
	}
	res, ok, _ := missListBatch(newBatchSession(t), nil, idStrings(1, 7), time.Time{}, time.Time{})
	if !ok || !res.fromNames || !slices.Equal(res.misses, []string{"5"}) || len(res.walk) != 0 {
		t.Errorf("ok=%v result=%+v; want the answer from the names, no walk", ok, res)
	}
	if len(got) != 7 || gotSeeds != "example.com" || len(*called) != 0 {
		t.Errorf("ids=%v seeds=%q per-IP queries=%d; want all 7 IPs in one query", got, gotSeeds, len(*called))
	}
}

// When that query fails, the per-IP chunks still answer, and the log says so.
func TestMissListBatchFallsBackToChunks(t *testing.T) {
	called := stubQueries(t, 3, nil, map[int64]bool{4: true})
	var logs bytes.Buffer
	res, ok, _ := missListBatch(newBatchSession(t), slog.New(slog.NewTextHandler(&logs, nil)), idStrings(1, 6), time.Time{}, time.Time{})
	if !ok || res.fromNames || !slices.Equal(res.misses, []string{"4"}) || len(*called) != 2 {
		t.Errorf("ok=%v result=%+v queries=%d; want the chunks' answer", ok, res, len(*called))
	}
	if !strings.Contains(logs.String(), "miss-list query from the scope's names failed; asking per IP instead") {
		t.Errorf("fallback not logged:\n%s", logs.String())
	}
}

// edgeRepo counts the look-ups of the names that resolve to an IP; with slow
// set, such a look-up lasts until its context ends.
type edgeRepo struct {
	repository.Repository
	slow  bool
	calls []string
}

func (r *edgeRepo) IncomingEdges(ctx context.Context, ent *dbt.Entity, since time.Time, labels ...string) ([]*dbt.Edge, error) {
	if len(labels) == 1 && labels[0] == "dns_record" {
		r.calls = append(r.calls, ent.Asset.Key())
		if r.slow {
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}
	return r.Repository.IncomingEdges(ctx, ent, since, labels...)
}

// The walk reads an IP's names, the expensive check, only for IPs that pass
// the cheap ones.
func TestSweepWalkChecksNamesLast(t *testing.T) {
	db := &edgeRepo{Repository: sqliteRepo(t)}
	var logs bytes.Buffer
	s := newFullSweepSession(t, db, &logs)
	missed := sweepIP(t, db, "www.example.com", "192.0.2.30", []int{22}, false)
	noPorts := sweepIP(t, db, "ns.example.com", "192.0.2.31", nil, false)
	probed := sweepIP(t, db, "mail.example.com", "192.0.2.32", []int{25}, true)
	s.backlog.done = []string{noPorts.ID, probed.ID, missed.ID}

	d := &sweepFakeDispatcher{}
	SweepMissedIPs(s, d)

	if !slices.Equal(d.sent, []string{"192.0.2.30"}) {
		t.Errorf("requeued %v, want only 192.0.2.30", d.sent)
	}
	if !slices.Equal(db.calls, []string{"192.0.2.30"}) {
		t.Errorf("read the names of %v, want only those of 192.0.2.30", db.calls)
	}
	if strings.Contains(logs.String(), "left out") {
		t.Errorf("reported IPs as left out:\n%s", logs.String())
	}
}

// An IP whose names cannot be read in time is left out, and that is logged.
func TestSweepWalkReportsUndecidedIPs(t *testing.T) {
	old := seedScopedTimeout
	seedScopedTimeout = 20 * time.Millisecond
	t.Cleanup(func() { seedScopedTimeout = old })

	db := &edgeRepo{Repository: sqliteRepo(t), slow: true}
	var logs bytes.Buffer
	s := newFullSweepSession(t, db, &logs)
	s.backlog.done = []string{
		sweepIP(t, db, "a.example.com", "192.0.2.40", []int{22}, false).ID,
		sweepIP(t, db, "b.example.com", "192.0.2.41", []int{22}, false).ID,
	}
	d := &sweepFakeDispatcher{}
	SweepMissedIPs(s, d)

	if len(d.sent) != 0 {
		t.Errorf("requeued %v, want nothing", d.sent)
	}
	if out := logs.String(); !strings.Contains(out, "some IPs were left out: their names could not be read in time") ||
		!strings.Contains(out, "plugin.ips=2") {
		t.Errorf("undecided IPs not logged:\n%s", out)
	}
}

// Both queries must select the same IPs. Needs HYPERMASS_TEST_POSTGRES_DSN.
func TestScopeNamesQueryMatchesPerIPQuery(t *testing.T) {
	dsn := os.Getenv("HYPERMASS_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("HYPERMASS_TEST_POSTGRES_DSN not set")
	}
	repo, err := assetdb.New(postgres.Postgres, dsn)
	if err != nil {
		t.Fatalf("open PostgreSQL asset database: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	db := postgresSQL(&sweepTestSession{db: wrap(repo), cfg: config.NewConfig()})

	var ids []int64
	id := func(e *dbt.Entity) string {
		n, _ := strconv.ParseInt(e.ID, 10, 64)
		ids = append(ids, n)
		return e.ID
	}
	open := []int{443}
	want := []string{
		id(sweepIP(t, repo, "names.test", "203.0.113.1", open, false)),           // the scope domain itself
		id(sweepIP(t, repo, "a.b.names.test", "203.0.113.2", open, false)),       // deep below it
		id(sweepIP(t, repo, "_sip._tcp.names.test", "203.0.113.3", open, false)), // '_' is no wildcard
		id(sweepIP(t, repo, "host.sub.second.test", "203.0.113.4", open, false)), // under a scope subdomain
	}
	for i, name := range []string{
		"notnames.test", "names.test.evil.net", "x-names.test", "namesatest.test", "names.testing", "second.test", "xsub.second.test",
	} {
		id(sweepIP(t, repo, name, "203.0.113."+strconv.Itoa(20+i), open, false))
	}
	id(sweepIP(t, repo, "done.names.test", "203.0.113.40", open, true))
	id(sweepIP(t, repo, "closed.names.test", "203.0.113.41", nil, false))
	// Shared address: another company's name first, then one of the scope's.
	sweepIP(t, repo, "www.other.net", "203.0.113.50", open, false)
	want = append(want, id(sweepIP(t, repo, "shared.names.test", "203.0.113.50", nil, false)))
	// In scope and missed, but not on the Done list.
	sweepIP(t, repo, "later.names.test", "203.0.113.60", open, false)

	ctx, since := context.Background(), time.Now().Add(-time.Hour)
	for _, seeds := range []string{"names.test\nsub.second.test", " Names.Test \n\nsub.second.test\nnames.test\na.b.names.test"} {
		fromNames, err := scopeNamesQuery(ctx, db, ids, seeds, since, since, 500)
		if err != nil {
			t.Fatalf("query from names: %v", err)
		}
		perIP, err := missListQuery(ctx, db, ids, seeds, since, since, 500)
		if err != nil {
			t.Fatalf("query per IP: %v", err)
		}
		if !slices.Equal(fromNames, want) || !slices.Equal(perIP, want) {
			t.Errorf("seeds %q:\nfrom names %v\nper IP     %v\nwant       %v", seeds, fromNames, perIP, want)
		}
	}
	if got, err := scopeNamesQuery(ctx, db, ids, "names.test", since, since, 2); err != nil || !slices.Equal(got, want[:2]) {
		t.Errorf("limit 2: %v, %v; want the first two Done IPs %v", got, err, want[:2])
	}
	if got, err := scopeNamesQuery(ctx, db, ids, "names.test", time.Now().Add(time.Hour), since, 500); err != nil || len(got) != 0 {
		t.Errorf("stale ports: %v, %v; want none", got, err)
	}
}
