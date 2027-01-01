// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package gleif

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// fakeRecords answers every LEI record request with the legal name given for
// that LEI, and the address 10001 New York.
type fakeRecords map[string]string

func (f fakeRecords) RoundTrip(req *http.Request) (*http.Response, error) {
	lei := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
	status, body := 404, ""
	if name, ok := f[lei]; ok {
		status, body = 200, fmt.Sprintf(`{"data":{"type":"lei-records","id":%q,"attributes":{"lei":%q,"entity":{
			"legalName":{"name":%q},"headquartersAddress":{"postalCode":"10001"}}}}}`, lei, lei, name)
	}
	return &http.Response{StatusCode: status, Header: http.Header{},
		Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

func useRecords(t *testing.T, f fakeRecords) {
	t.Helper()
	gleifClient = &http.Client{Transport: f}
	t.Cleanup(func() { gleifClient = nil })
}

func lei(n int) string { return fmt.Sprintf("54930000000000000%03d", n) }

func record(n int, name string) *LEIRecord {
	r := &LEIRecord{ID: lei(n)}
	r.Attributes.Entity.LegalName.Name = name
	return r
}

func storeOrg(t *testing.T, s *gleifTestSession, name string) *dbt.Entity {
	t.Helper()
	ent, err := s.db.CreateAsset(context.Background(), &oamorg.Organization{ID: name, Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return ent
}

// An organization does not get a second LEI, nor the legal name that goes
// with it: "Umbrella Stark" became "Vandelay International Limited" that way.
func TestSecondLEIIsRefused(t *testing.T) {
	g, s := newGLEIFTest(t)
	e := &et.Event{Session: s, Dispatcher: nopDispatcher{}}
	ent := storeOrg(t, s, "umbrella stark")

	if id, _ := g.fuzzy.store(e, ent, record(1, "Umbrella Stark"), 100); id == nil {
		t.Fatal("the organization did not get its LEI")
	}
	if id, fits := g.fuzzy.store(e, ent, record(2, "Vandelay International Limited"), 100); id != nil || fits {
		t.Error("the organization got the LEI of another company")
	}
	if leis := g.orgLEIs(e, ent); len(leis) != 1 {
		t.Errorf("the organization has %d LEIs, want 1", len(leis))
	}
	if got := ent.Asset.(*oamorg.Organization).LegalName; got != "umbrella stark" {
		t.Errorf("legal name = %q", got)
	}
}

// An organization that is mixed already keeps its own LEI only.
func TestLEIOfMixedOrganization(t *testing.T) {
	useRecords(t, fakeRecords{lei(1): "Vandelay International Limited", lei(2): "Umbrella Stark", lei(3): "Soylent Limited"})
	g, s := newGLEIFTest(t)
	e := &et.Event{Session: s, Dispatcher: nopDispatcher{}}
	ent := storeOrg(t, s, "umbrella stark")
	for i := 1; i <= 3; i++ {
		if _, err := org.CreateOrgLEICode(s, ent, lei(i), g.source); err != nil {
			t.Fatal(err)
		}
	}

	own := g.orgEntityToLEI(e, ent)
	if own == nil || own.Asset.(*oamgen.Identifier).ID != lei(2) {
		t.Fatalf("own LEI = %v, want %s", own, lei(2))
	}
	if got, err := g.orgByLEI(e, lei(2)); err != nil || got.ID != ent.ID {
		t.Errorf("not found by its own LEI: %v", err)
	}
	if got, err := g.orgByLEI(e, lei(1)); err == nil {
		t.Errorf("found as %s by the LEI of another company", got.Asset.Key())
	}
	if g.updateOrgFromLEIRecord(e, ent, record(3, "Soylent Limited"), 100) {
		t.Error("updated from the record of another company")
	}
	if !g.updateOrgFromLEIRecord(e, ent, record(2, "Umbrella Stark"), 100) {
		t.Error("not updated from its own record")
	}
}

// A longer legal name is taken only if the address agrees, for one record.
func TestLongerNameNeedsTheAddress(t *testing.T) {
	useRecords(t, fakeRecords{lei(1): "Hooli Process Paints (India) Private Limited", lei(2): "Wayne-Kent International Inc."})
	g, s := newGLEIFTest(t)
	e := &et.Event{Session: s, Dispatcher: nopDispatcher{}}
	_ = g

	locate := func(ent *dbt.Entity, postal string) {
		loc, err := s.db.CreateAsset(context.Background(), &oamcon.Location{Address: "1 Example Street " + postal, City: "new york", Country: "US", PostalCode: postal})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.CreateEdge(context.Background(), &dbt.Edge{Relation: &oamgen.SimpleRelation{Name: "location"},
			FromEntity: ent, ToEntity: loc}); err != nil {
			t.Fatal(err)
		}
	}

	hooli := storeOrg(t, s, "hooli process")
	hooliNames := map[string]string{"hooli process paints (india) private limited": lei(1)}
	locate(hooli, "")
	if rec, _ := filterFuzzyCompletions(e, hooli, "hooli process", hooliNames); rec != nil {
		t.Errorf("took the record of %s", rec.Attributes.Entity.LegalName.Name)
	}

	mt := storeOrg(t, s, "wayne-kent")
	mtNames := map[string]string{"wayne-kent international inc.": lei(2)}
	if rec, _ := filterFuzzyCompletions(e, mt, "wayne-kent", mtNames); rec != nil {
		t.Error("took a longer name without an address")
	}
	locate(mt, "10001")
	if rec, _ := filterFuzzyCompletions(e, mt, "wayne-kent", mtNames); rec == nil || rec.ID != lei(2) {
		t.Error("the longer legal name at the same address was not taken")
	}
}
