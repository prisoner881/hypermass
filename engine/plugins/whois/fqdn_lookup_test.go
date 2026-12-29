// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package whois

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	whoisparser "github.com/likexian/whois-parser"
	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// These tests run fqdnLookup.check() against a fake RDAP server and a fake
// port-43 WHOIS, and assert that the domain is marked monitored only when
// the lookup completed.

const (
	whoisNoMatch = "No match for \"EXAMPLE.COM\".\n>>> Last update of whois database: 2026-10-11T00:00:00Z <<<\n"
	whoisLimit   = "WHOIS LIMIT EXCEEDED - SEE WWW.PIR.ORG/WHOIS FOR DETAILS\n"
	rdapDomain   = `{"objectClassName":"domain","ldhName":"EXAMPLE.COM","status":["active"],
		"events":[{"eventAction":"registration","eventDate":"2000-01-01T00:00:00Z"},
		{"eventAction":"last changed","eventDate":"2026-01-01T00:00:00Z"}]}`
)

type rdapReply struct {
	status int
	body   string
}

type fakeRDAP struct {
	reply rdapReply
	calls int
	url   string
}

func (f *fakeRDAP) RoundTrip(req *http.Request) (*http.Response, error) {
	f.calls++
	f.url = req.URL.String()
	return &http.Response{
		StatusCode: f.reply.status,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(f.reply.body)),
		Request:    req,
	}, nil
}

type noopSem struct{}

func (noopSem) Acquire()   {}
func (noopSem) Release()   {}
func (noopSem) InUse() int { return 0 }
func (noopSem) Cap() int   { return 1 }

type whoisTestSession struct {
	et.Session
	db      repository.Repository
	cfg     *config.Config
	clients *et.SessionHTTPClients
}

func (s *whoisTestSession) Ctx() context.Context            { return context.Background() }
func (s *whoisTestSession) Log() *slog.Logger               { return discardLog() }
func (s *whoisTestSession) NetSem() et.SessionSemaphone     { return noopSem{} }
func (s *whoisTestSession) Config() *config.Config          { return s.cfg }
func (s *whoisTestSession) DB() repository.Repository       { return s.db }
func (s *whoisTestSession) Clients() *et.SessionHTTPClients { return s.clients }
func (s *whoisTestSession) Done() bool                      { return false }

type nopDispatcher struct{ et.Dispatcher }

func (nopDispatcher) DispatchEvent(*et.Event) error { return nil }

func discardLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// The IANA bootstrap is fetched once per process; seed it so no test goes
// to the network. Only "com" has an RDAP server here.
func seedRDAPBootstrap() {
	bootstrapOnce.Do(func() {
		bootstrapMap = map[string][]string{"com": {"https://rdap.test/"}}
	})
}

// whoisCalls counts the port-43 queries of the current test. The handler
// waits for each query's reply, so reading it after check() is safe.
var whoisCalls int

// whoisServer is the server named in the last port-43 query.
var whoisServer string

// newWhoisTest returns the handler and an event for example.com whose RDAP
// request gets rdap and whose port-43 query returns whoisReply / whoisErr.
func newWhoisTest(t *testing.T, rdap rdapReply, whoisReply string, whoisErr error) (*fqdnLookup, *et.Event, *fakeRDAP) {
	t.Helper()
	return newWhoisTestFor(t, "example.com", rdap, whoisReply, whoisErr)
}

// newWhoisTestFor is newWhoisTest for another name.
func newWhoisTestFor(t *testing.T, name string, rdap rdapReply, whoisReply string, whoisErr error) (*fqdnLookup, *et.Event, *fakeRDAP) {
	t.Helper()
	seedRDAPBootstrap()

	orig := whoisQuery
	whoisCalls, whoisServer = 0, ""
	whoisQuery = func(_, server string) (string, error) {
		whoisCalls++
		whoisServer = server
		return whoisReply, whoisErr
	}
	t.Cleanup(func() { whoisQuery = orig })

	db, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "assets.db"))
	if err != nil {
		t.Fatalf("failed to open the test asset database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cfg := config.NewConfig()
	cfg.Transformations = map[string]*config.Transformation{
		"FQDN->ALL": {From: "fqdn", To: "all", TTL: 1440},
	}
	ft := &fakeRDAP{reply: rdap}
	s := &whoisTestSession{db: db, cfg: cfg, clients: &et.SessionHTTPClients{General: &http.Client{Transport: ft}}}

	ent, err := db.CreateAsset(context.Background(), &oamdns.FQDN{Name: name})
	if err != nil {
		t.Fatal(err)
	}

	w := NewWHOIS().(*whois)
	w.log = discardLog()
	r := &fqdnLookup{name: w.name + "-Handler", plugin: w}
	return r, &et.Event{Name: name, Entity: ent, Session: s, Dispatcher: nopDispatcher{}}, ft
}

func marked(e *et.Event, src *et.Source) bool {
	return support.AssetMonitoredWithinTTL(e.Session, e.Entity, src, time.Now().Add(-time.Hour))
}

func storedDomainRecord(e *et.Event) bool {
	ents, err := e.Session.DB().FindEntitiesByContent(context.Background(), oam.DomainRecord, time.Time{}, 1,
		dbt.ContentFilters{"domain": "example.com"})
	return err == nil && len(ents) > 0
}

func TestWHOISTestRepliesParseAsExpected(t *testing.T) {
	if _, err := whoisparser.Parse(whoisNoMatch); !errors.Is(err, whoisparser.ErrNotFoundDomain) {
		t.Errorf("no-match reply parsed with %v, want ErrNotFoundDomain", err)
	}
	if _, err := whoisparser.Parse(whoisLimit); !errors.Is(err, whoisparser.ErrDomainLimitExceed) {
		t.Errorf("limit reply parsed with %v, want ErrDomainLimitExceed", err)
	}
}

func TestWHOISMarkedOnlyWhenAnswered(t *testing.T) {
	cases := []struct {
		name       string
		rdap       rdapReply
		whois      string
		whoisErr   error
		wantMarked bool
		wantRecord bool
		wantWHOIS  int
	}{
		{"RDAP record", rdapReply{200, rdapDomain}, "", errors.New("unused"), true, true, 0},
		{"RDAP 404, WHOIS would be unreachable", rdapReply{404, `{"errorCode":404}`}, "", errors.New("connection refused"), true, false, 0},
		{"RDAP 404, WHOIS would have no match", rdapReply{404, `{"errorCode":404}`}, whoisNoMatch, nil, true, false, 0},
		{"RDAP down, WHOIS no match", rdapReply{503, "busy"}, whoisNoMatch, nil, true, false, 1},
		{"RDAP down, WHOIS unreachable", rdapReply{503, "busy"}, "", errors.New("connection refused"), false, false, 1},
		{"RDAP rate limited, WHOIS limit", rdapReply{429, "slow down"}, whoisLimit, nil, false, false, 1},
		{"RDAP undecodable, WHOIS unreachable", rdapReply{200, "<html>"}, "", errors.New("timeout"), false, false, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, e, ft := newWhoisTest(t, c.rdap, c.whois, c.whoisErr)
			if err := r.check(e); err != nil {
				t.Fatalf("check returned an error: %v", err)
			}
			if ft.calls != 1 {
				t.Fatalf("made %d RDAP requests, want 1", ft.calls)
			}
			if whoisCalls != c.wantWHOIS {
				t.Errorf("made %d WHOIS queries, want %d", whoisCalls, c.wantWHOIS)
			}
			if got := marked(e, r.plugin.source); got != c.wantMarked {
				t.Errorf("marked = %v, want %v", got, c.wantMarked)
			}
			if got := storedDomainRecord(e); got != c.wantRecord {
				t.Errorf("DomainRecord stored = %v, want %v", got, c.wantRecord)
			}
		})
	}
}

// Only registered domains are looked up. Hosts below a zone on the private
// section of the Public Suffix List are not.
func TestWHOISOnlyRegisteredDomains(t *testing.T) {
	for _, c := range []struct {
		name string
		want bool
	}{
		{"example.com", true},
		{"example.co.uk", true},
		{"amazonaws.com", true},
		{"city.kawasaki.jp", true}, // exception to the *.kawasaki.jp rule
		{"example.unlistedtld", true},
		{"example.uk.com", true},
		{"example.co.com", true},
		{"www.example.uk.com", false},
		{"uk.com", false},
		{"www.example.com", false},
		{"www.example.co.uk", false},
		{"co.uk", false},
		{"com", false},
		{"ec2-192-0-2-1.us-east-2.compute.amazonaws.com", false},
		{"ec2-192-0-2-1.compute-1.amazonaws.com", false},
		{"x.cloudfront.net", false},
		{"x.awsglobalaccelerator.com", false},
		{"x.azurewebsites.net", false},
		{"cloudfront.net", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			// RDAP and WHOIS both fail, so a lookup reaches whichever
			// source the TLD has.
			r, e, ft := newWhoisTestFor(t, c.name, rdapReply{503, "busy"}, "", errors.New("connection refused"))
			if err := r.check(e); err != nil {
				t.Fatalf("check returned an error: %v", err)
			}
			if got := ft.calls+whoisCalls > 0; got != c.want {
				t.Errorf("looked up = %v (RDAP %d, WHOIS %d), want %v", got, ft.calls, whoisCalls, c.want)
			}
		})
	}
}

// CentralNic sells names below uk.com, so RDAP and WHOIS go to its servers
// and an RDAP 404 does not end the lookup.
func TestWHOISCentralNicName(t *testing.T) {
	const reply = "Domain Name: EXAMPLE.UK.COM\nRegistry Domain ID: D1-CNIC\n" +
		"Creation Date: 2000-01-01T00:00:00.0Z\nUpdated Date: 2026-01-01T00:00:00.0Z\n" +
		"Registry Expiry Date: 2030-01-01T00:00:00.0Z\nDomain Status: ok https://icann.org/epp#ok\n"

	r, e, ft := newWhoisTestFor(t, "example.uk.com", rdapReply{404, `{"errorCode":404}`}, reply, nil)
	if err := r.check(e); err != nil {
		t.Fatalf("check returned an error: %v", err)
	}
	if want := "https://rdap.centralnic.com/uk.com/domain/example.uk.com"; ft.calls != 1 || ft.url != want {
		t.Errorf("made %d RDAP requests, last %q; want 1 to %q", ft.calls, ft.url, want)
	}
	if whoisCalls != 1 || whoisServer != "whois.centralnic.com" {
		t.Errorf("made %d WHOIS queries, last to %q; want 1 to whois.centralnic.com", whoisCalls, whoisServer)
	}
	ents, err := e.Session.DB().FindEntitiesByContent(context.Background(), oam.DomainRecord, time.Time{}, 1,
		dbt.ContentFilters{"domain": "example.uk.com"})
	if err != nil || len(ents) != 1 {
		t.Errorf("the WHOIS record was not stored: %v", err)
	}
	if !marked(e, r.plugin.source) {
		t.Error("the domain was not marked monitored")
	}
}

// The RDAP 404 of a CentralNic name is not final while WHOIS has not answered.
func TestWHOISCentralNicNameRetriedWhenWHOISFails(t *testing.T) {
	r, e, _ := newWhoisTestFor(t, "example.uk.com", rdapReply{404, `{"errorCode":404}`}, "", errors.New("connection refused"))
	if err := r.check(e); err != nil {
		t.Fatalf("check returned an error: %v", err)
	}
	if marked(e, r.plugin.source) {
		t.Error("the domain was marked monitored although WHOIS failed")
	}
}

// A cloud host is left exactly as DNS stored it.
func TestWHOISLeavesCloudHostAlone(t *testing.T) {
	r, e, ft := newWhoisTestFor(t, "d111.cloudfront.net", rdapReply{200, rdapDomain}, whoisNoMatch, nil)
	ctx := context.Background()
	db := e.Session.DB()

	ptr, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "1.2.0.192.in-addr.arpa"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateEdge(ctx, &dbt.Edge{
		Relation:   &oamdns.BasicDNSRelation{Name: "dns_record", Header: oamdns.RRHeader{RRType: 12, Class: 1}},
		FromEntity: ptr,
		ToEntity:   e.Entity,
	}); err != nil {
		t.Fatal(err)
	}

	if err := r.check(e); err != nil {
		t.Fatalf("check returned an error: %v", err)
	}
	if ft.calls != 0 || whoisCalls != 0 {
		t.Errorf("made %d RDAP and %d WHOIS queries, want none", ft.calls, whoisCalls)
	}
	if in, err := db.IncomingEdges(ctx, e.Entity, time.Time{}); err != nil || len(in) != 1 {
		t.Errorf("%d incoming edges, want the 1 PTR edge: %v", len(in), err)
	}
	if out, _ := db.OutgoingEdges(ctx, e.Entity, time.Time{}); len(out) != 0 {
		t.Errorf("%d outgoing edges, want none", len(out))
	}
}

func TestWHOISAnswered(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{whoisparser.ErrNotFoundDomain, true},
		{whoisparser.ErrReservedDomain, true},
		{whoisparser.ErrPremiumDomain, true},
		{whoisparser.ErrBlockedDomain, true},
		{errWHOISDomainMismatch, true},
		{whoisparser.ErrDomainLimitExceed, false},
		{whoisparser.ErrDomainDataInvalid, false},
		{errors.New("WHOIS: empty response"), false},
		{context.DeadlineExceeded, false},
	} {
		if got := whoisAnswered(c.err); got != c.want {
			t.Errorf("whoisAnswered(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}
