// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package org

import (
	"context"
	"testing"

	"github.com/google/uuid"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// noScope is a session scope that holds nothing.
type noScope struct{ et.Scope }

func (noScope) IsAssociated(*et.Association) ([]*et.Association, error) {
	return nil, context.Canceled
}

type noBacklog struct{ et.Backlog }

func (noBacklog) Has(*dbt.Entity) bool { return false }

type mergeTestSession struct{ *findTestSession }

func (mergeTestSession) Scope() et.Scope     { return noScope{} }
func (mergeTestSession) Backlog() et.Backlog { return noBacklog{} }

var subsidiary = &general.SimpleRelation{Name: "subsidiary"}

type mergeTest struct {
	*testing.T
	sess mergeTestSession
	src  *et.Source
}

func newMergeTest(t *testing.T) *mergeTest {
	return &mergeTest{T: t, src: &et.Source{Name: "GLEIF", Confidence: 100},
		sess: mergeTestSession{&findTestSession{id: uuid.New(), db: newOrgTestDB(t)}}}
}

func (t *mergeTest) add(obj *dbt.Entity, name, jurisdiction, regID string) *dbt.Entity {
	t.Helper()
	o := &oamorg.Organization{Name: name, Jurisdiction: jurisdiction, RegistrationID: regID}
	var ent *dbt.Entity
	var err error
	if obj == nil {
		ent, err = CreateOrgAsset(t.sess, nil, nil, o, t.src)
	} else {
		ent, err = CreateOrgAsset(t.sess, obj, subsidiary, o, t.src)
	}
	if err != nil || ent == nil {
		t.Fatalf("failed to store %s: %v", name, err)
	}
	return ent
}

// The Umbrella Stark incident: the subsidiaries of unrelated groups were
// merged into one organization, because their names had everything except the
// company itself in common.
func TestAlikeNamesAreNotMerged(t *testing.T) {
	m := newMergeTest(t)
	ms := m.add(nil, "Umbrella Stark", "US-DE", "900001")
	india := m.add(ms, "Umbrella Stark India Services Private Limited", "IN", "U1")
	if acme := m.add(ms, "Acme India Services Private Limited", "IN", "U2"); acme.ID == india.ID {
		t.Error("Acme India was merged with Umbrella Stark India")
	}

	hooli := m.add(ms, "Hooli Process", "US-CA", "")
	if got := m.add(ms, "Hooli Process Paints (India) Private Limited", "IN", "U3"); got.ID == hooli.ID {
		t.Error("the Indian subsidiary was merged with its parent")
	}
}

// The same company is still found, however its name is written.
func TestSameOrganizationIsStillFound(t *testing.T) {
	m := newMergeTest(t)
	parent := m.add(nil, "Example Holdings", "US-DE", "1")
	child := m.add(parent, "Widget Makers LLC", "US-DE", "2")
	for _, name := range []string{"Widget Makers LLC", "WIDGET MAKERS, L.L.C.", "Widget Makers"} {
		if got := m.add(parent, name, "US-DE", "2"); got.ID != child.ID {
			t.Errorf("%s was stored again", name)
		}
		if got := m.add(parent, name, "", ""); got.ID != child.ID {
			t.Errorf("%s without a registration number was stored again", name)
		}
	}
}

// Another registration number is another company, even under the same name.
func TestOtherRegistrationNumberIsAnotherCompany(t *testing.T) {
	m := newMergeTest(t)
	parent := m.add(nil, "Example Holdings", "US-DE", "1")
	de := m.add(parent, "Initech", "DE", "HRB 1234")
	pl := m.add(parent, "Initech", "PL", "0000123")
	if pl.ID == de.ID {
		t.Fatal("two registered companies were merged")
	}
	// both are found again, and the number may be written differently
	if got := m.add(parent, "Initech", "DE", "HRB1234"); got.ID != de.ID {
		t.Error("the German company was stored again")
	}
	if got := m.add(parent, "Initech", "PL", "0000123"); got.ID != pl.ID {
		t.Error("the Polish company was stored again")
	}
}

// Each US state numbers its own companies.
func TestSameNumberInAnotherState(t *testing.T) {
	m := newMergeTest(t)
	a := m.add(nil, "Alpha Widgets Inc.", "US-DE", "4711")
	if b := m.add(nil, "Omega Gadgets Inc.", "US-NY", "4711"); b.ID == a.ID {
		t.Error("a New York company was merged with one of Delaware")
	}
	if got := m.add(nil, "Alpha Widgets Incorporated", "US", "4711"); got.ID != a.ID {
		t.Error("the same company was stored again")
	}
}

// Organizations that are mixed already stop collecting companies: those
// stored on them by mistake get an organization of their own, once.
func TestMixedOrganizationLosesItsPull(t *testing.T) {
	m := newMergeTest(t)
	ms := m.add(nil, "Umbrella Stark", "US-DE", "900001")
	parent := m.add(nil, "Globex Corporation", "US-DE", "1")

	// what the old code left behind
	name, reg := "Initech India Private Limited", "U99999PN2000"
	if _, err := CreateOrgNameClaim(m.sess, ms, name, m.src); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateOrgRegistrationIDClaim(m.sess, ms, reg, m.src); err != nil {
		t.Fatal(err)
	}
	if err := CreateOrgJurisdictionClaim(m.sess, ms, "IN"); err != nil {
		t.Fatal(err)
	}
	if err := createRelation(context.Background(), m.sess, parent, subsidiary, ms, m.src); err != nil {
		t.Fatal(err)
	}

	first := m.add(parent, name, "IN", reg)
	if first.ID == ms.ID {
		t.Fatal("the mixed organization still attracts the company")
	}
	if again := m.add(parent, name, "IN", reg); again.ID != first.ID {
		t.Error("the company is stored anew each time")
	}
	if got := m.add(nil, "Umbrella Stark", "US-DE", "900001"); got.ID != ms.ID {
		t.Error("the organization itself is no longer found")
	}
}
