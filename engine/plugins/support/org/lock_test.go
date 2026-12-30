// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package org

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	et "github.com/owasp-amass/amass/v5/engine/types"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// slowOrgDB holds back the creation of one organization until released.
type slowOrgDB struct {
	repository.Repository
	name    string
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (d *slowOrgDB) CreateAsset(ctx context.Context, a oam.Asset) (*dbt.Entity, error) {
	if o, ok := a.(*oamorg.Organization); ok && o.Name == d.name {
		d.once.Do(func() { close(d.entered); <-d.release })
	}
	return d.Repository.CreateAsset(ctx, a)
}

func newOrgTestDB(t *testing.T) repository.Repository {
	t.Helper()
	db, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "assets.db"))
	if err != nil {
		t.Fatalf("failed to open the test asset database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// Storing one organization does not wait for an unrelated one.
func TestCreateOrgDoesNotWaitForOthers(t *testing.T) {
	db := &slowOrgDB{Repository: newOrgTestDB(t), name: genNormName(&oamorg.Organization{Name: "Slow Widgets"}),
		entered: make(chan struct{}), release: make(chan struct{})}
	sess := &findTestSession{id: uuid.New(), db: db}
	src := &et.Source{Name: "test", Confidence: 100}

	slow := make(chan struct{})
	go func() {
		defer close(slow)
		_, _ = CreateOrgAsset(sess, nil, nil, &oamorg.Organization{Name: "Slow Widgets"}, src)
	}()
	select {
	case <-db.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the slow organization was never created")
	}

	done := make(chan error, 1)
	finished := make(chan struct{})
	defer func() { <-finished }()                // before the database closes
	defer func() { close(db.release); <-slow }() // runs first
	go func() {
		defer close(finished)
		_, err := CreateOrgAsset(sess, nil, nil, &oamorg.Organization{Name: "Quick Gadgets"}, src)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("an unrelated organization waited for the slow one")
	}
}

// Many tasks storing the same organization at once still create it once, also
// when only some of them know its legal name.
func TestCreateOrgOnceWhenConcurrent(t *testing.T) {
	db := newOrgTestDB(t)
	sess := &findTestSession{id: uuid.New(), db: db}
	src := &et.Source{Name: "test", Confidence: 100}

	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		o := &oamorg.Organization{Name: "Acme Rockets"}
		if i%2 == 0 {
			o.LegalName = "Acme Rockets Holdings International"
		}
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = CreateOrgAsset(sess, nil, nil, o, src) }()
	}
	wg.Wait()

	ents, err := db.FindEntitiesByType(context.Background(), oam.Organization, time.Now().Add(-time.Hour), 0)
	if err != nil || len(ents) != 1 {
		t.Errorf("%d organizations were created (%v), want 1", len(ents), err)
	}
}

// Tasks sharing locks in a different order do not block each other.
func TestLockOrgOrder(t *testing.T) {
	a := &oamorg.Organization{Name: "alpha", LegalName: "Beta", RegistrationID: "1"}
	b := &oamorg.Organization{Name: "beta", LegalName: "Alpha", RegistrationID: "1"}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		for i := 0; i < 200; i++ {
			wg.Add(2)
			go func() { defer wg.Done(); lockOrg("Alpha", a)() }()
			go func() { defer wg.Done(); lockOrg("Beta", b)() }()
		}
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the locks block each other")
	}
}
