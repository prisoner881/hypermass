// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/sessions/scope"
	et "github.com/owasp-amass/amass/v5/engine/types"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

// realScopeSession uses the engine's own scope, association included.
type realScopeSession struct {
	ownerTestSession
	real et.Scope
}

func (s *realScopeSession) Scope() et.Scope { return s.real }

// A domain joins the scope because of its registrant, and only its
// registrant: not because of who sold it, who administers it, a registrar
// standing in for its customer, or a street address shared with the target.
// Each case runs through all the ways a domain can be added: from the
// organization, from the address, from the domain record and from the FQDN.
func TestOnlyTheRegistrantAddsADomain(t *testing.T) {
	const target, registrar, address = "Acme Widgets, Inc.", "Globex Domains, LLC", "1 main street"
	for _, c := range []struct {
		name                  string
		inScope               string // the organization in scope
		label                 string // the contact that names it
		organization, address string
		admit                 bool
	}{
		{"registrant", target, "registrant_contact", target, "", true},
		{"registrant elsewhere", target, "registrant_contact", target, "2 other street", true},
		{"administrative contact", target, "admin_contact", target, "", false},
		{"technical contact", target, "technical_contact", target, "", false},
		{"the target is the registrar", registrar, "registrant_contact", "Initech Ltd", "", false},
		{"the registrar stands in", "Globex Japan KK", "registrant_contact", "Globex Japan KK", "", false},
		{"a stand-in, registrar not published", "CSC Japan KK", "registrant_contact", "CSC Japan KK", "", false},
		{"a privacy service", "Redacted for Privacy", "registrant_contact", "Redacted for Privacy", "", false},
		{"same address", target, "registrant_contact", "Initech Ltd", address, false},
	} {
		for _, way := range []string{"organization", "location", "record", "fqdn"} {
			t.Run(c.name+"/"+way, func(t *testing.T) {
				db, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "assets.db"))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = db.Close() })

				id := uuid.New()
				cfg := config.NewConfig()
				cfg.AddDomains("acme.example")
				cfg.GraphDBs = []*config.Database{{System: "sqlite", Primary: true, DBName: id.String()}}
				cfg.Transformations = map[string]*config.Transformation{}
				for _, from := range []string{"fqdn", "domainrecord", "contactrecord", "organization", "location"} {
					cfg.Transformations[from+"->all"] = &config.Transformation{From: from, To: "all", TTL: 1440, Confidence: 50}
				}
				sess := &realScopeSession{ownerTestSession: ownerTestSession{id: id, db: db, cfg: cfg}}
				sess.real = scope.CreateFromConfigScope(sess)

				ctx := context.Background()
				create := func(a oam.Asset) *dbt.Entity {
					ent, err := db.CreateAsset(ctx, a)
					if err != nil || ent == nil {
						t.Fatalf("failed to create %T: %v", a, err)
					}
					return ent
				}
				edge := func(label string, from, to *dbt.Entity) {
					if _, err := db.CreateEdge(ctx, &dbt.Edge{
						Relation: &general.SimpleRelation{Name: label}, FromEntity: from, ToEntity: to,
					}); err != nil {
						t.Fatal(err)
					}
				}
				orgs := map[string]*dbt.Entity{}
				org := func(name string) *dbt.Entity {
					if orgs[name] == nil {
						orgs[name] = create(&oamorg.Organization{ID: uuid.NewString(), Name: name})
					}
					return orgs[name]
				}
				loc := func(street string) *dbt.Entity {
					return create(&oamcon.Location{Address: street + " springfield il us", Building: "x",
						BuildingNumber: street[:1], StreetName: street[2:], City: "springfield", Province: "il", Country: "us"})
				}

				fqdn := create(&oamdns.FQDN{Name: "widgets.example"})
				rec := create(&oamreg.DomainRecord{Domain: "widgets.example", Name: "widgets"})
				edge("registration", fqdn, rec)
				contact := func(label, name, street string) {
					cr := create(&oamcon.ContactRecord{DiscoveredAt: "widgets.example " + label})
					edge(label, rec, cr)
					edge("organization", cr, org(name))
					if street != "" {
						edge("location", cr, loc(street))
					}
				}
				if c.name != "a stand-in, registrar not published" {
					contact("registrar_contact", registrar, "")
				}
				contact(c.label, c.organization, c.address)

				known, place := org(c.inScope), loc(address)
				sess.real.Add(known.Asset)
				sess.real.Add(place.Asset)

				h := &horizPlugin{name: "Horizontals", log: sess.Log()}
				ev := &et.Event{Session: sess}
				switch way {
				case "organization":
					ev.Entity = known
					_ = (&horOrg{name: "org", plugin: h}).check(ev)
				case "location":
					ev.Entity = place
					_ = (&horLocation{name: "loc", plugin: h}).check(ev)
				case "record":
					ev.Entity = rec
					_ = (&horRegRec{name: "rec", plugin: h}).check(ev)
				case "fqdn":
					ev.Entity = fqdn
					_ = (&horfqdn{name: "fqdn", plugin: h}).check(ev)
				}

				_, conf := sess.real.IsAssetInScope(fqdn.Asset, 0)
				// only an in-scope address cannot lead to the registrant's domain
				want := c.admit && way != "location"
				if got := conf > 0; got != want {
					t.Errorf("domain in scope: %v, want %v", got, want)
				}
				if !c.admit && c.organization != c.inScope {
					if _, conf := sess.real.IsAssetInScope(org(c.organization).Asset, 100); conf >= 100 {
						t.Errorf("the unrelated organization %q was added to the scope", c.organization)
					}
				}
			})
		}
	}
}
