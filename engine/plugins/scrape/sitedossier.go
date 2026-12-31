// Copyright (c) by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scrape

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/caffix/stringset"
	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/time/rate"
)

const (
	siteDossierURL = "http://www.sitedossier.com/parentdomain/"
	// siteDossierInterval is the delay the site's robots.txt asks for.
	siteDossierInterval = time.Minute
	// siteDossierTimeout leaves room for a caching proxy that enforces the
	// same delay and holds a request until its turn.
	siteDossierTimeout = 2 * time.Minute
	// siteDossierPageSize is the number of names on a full page.
	siteDossierPageSize = 100
	// siteDossierMaxPages keeps one domain well under the 30 minutes
	// without progress after which oam_enum starts the session-end work.
	siteDossierMaxPages = 10
	// siteDossierBudget is how long a session goes on asking the site, from
	// its first lookup. At one request per minute, a company with 100
	// domains would otherwise wait for this source alone for hours.
	siteDossierBudget = 10 * time.Minute
	// siteDossierMaxFailures lookups in a row without an answer end the
	// session's lookups early. When several engines share the site's delay
	// through a proxy, every request waits longer than its timeout.
	siteDossierMaxFailures = 2
)

// errSiteDossierSkipped is returned for the domains that are not looked up
// because the session has given up on the site.
var errSiteDossierSkipped = errors.New("not looked up in this session")

// siteDossierUse is what one session has spent on the site.
type siteDossierUse struct {
	first    time.Time
	failures int
	gaveUp   bool
}

type siteDossier struct {
	name   string
	log    *slog.Logger
	rlimit *rate.Limiter
	source *et.Source
	// turn is held while one domain's pages are fetched. Interleaving the
	// domains would finish all of them late instead of one after another.
	turn chan struct{}

	mu   sync.Mutex
	uses map[uuid.UUID]*siteDossierUse
}

func NewSiteDossier() et.Plugin {
	return &siteDossier{
		name:   "SiteDossier",
		rlimit: rate.NewLimiter(rate.Every(siteDossierInterval), 1),
		turn:   make(chan struct{}, 1),
		uses:   make(map[uuid.UUID]*siteDossierUse),
		source: &et.Source{
			Name:       "SiteDossier",
			Confidence: 60,
		},
	}
}

func (sd *siteDossier) Name() string {
	return sd.name
}

func (sd *siteDossier) Start(r et.Registry) error {
	sd.log = r.Log().WithGroup("plugin").With("name", sd.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       sd,
		Name:         sd.name + "-Handler",
		Position:     37,
		Exclusive:    true,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   []string{string(oam.FQDN)},
		EventType:    oam.FQDN,
		Callback:     sd.check,
	}); err != nil {
		return err
	}

	sd.log.Info("Plugin started")
	return nil
}

func (sd *siteDossier) Stop() {
	sd.log.Info("Plugin stopped")
}

func (sd *siteDossier) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}

	if !support.HasSLDInScope(e) {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.FQDN), sd.name)
	if err != nil {
		return err
	}

	var names []*dbt.Entity
	if !support.AssetMonitoredWithinTTL(e.Session, e.Entity, sd.source, since) {
		names, err = sd.query(e, fqdn.Name)
		if err == nil {
			support.MarkAssetMonitored(e.Session, e.Entity, sd.source)
		} else if e.Session.Ctx().Err() == nil && !errors.Is(err, errSiteDossierSkipped) {
			support.LogLookupFailure(sd.log, sd.name, fqdn.Name, err.Error())
		}
	}

	if len(names) > 0 {
		sd.process(e, names)
	}
	return nil
}

// query returns the stored names for the domain. An error means that the
// list is incomplete; check() marks the name monitored only when there is
// none. Names from the pages before a failure are returned with the error.
func (sd *siteDossier) query(e *et.Event, name string) ([]*dbt.Entity, error) {
	subs := stringset.New()
	defer subs.Close()

	err := sd.fetch(e, name, subs)
	return sd.store(e, subs.Slice()), err
}

// fetch walks the domain's pages and adds the in-scope names to subs.
func (sd *siteDossier) fetch(e *et.Event, name string, subs *stringset.Set) error {
	select {
	case <-e.Session.Ctx().Done():
		return e.Session.Ctx().Err()
	case sd.turn <- struct{}{}:
	}
	defer func() { <-sd.turn }()

	if !sd.mayAsk(e.Session, time.Now()) {
		return errSiteDossierSkipped
	}
	err := sd.pages(e, name, subs)
	sd.asked(e.Session, err)
	return err
}

// mayAsk reports whether the session still looks up domains on the site. The
// skipped domains stay unmarked, so a later session asks for them.
func (sd *siteDossier) mayAsk(s et.Session, now time.Time) bool {
	sd.mu.Lock()
	defer sd.mu.Unlock()

	id := s.ID()
	u, ok := sd.uses[id]
	if !ok {
		u = &siteDossierUse{first: now}
		sd.uses[id] = u
		context.AfterFunc(s.Ctx(), func() {
			sd.mu.Lock()
			defer sd.mu.Unlock()
			delete(sd.uses, id)
		})
	}
	if u.gaveUp {
		return false
	}
	if u.failures >= siteDossierMaxFailures || now.Sub(u.first) >= siteDossierBudget {
		u.gaveUp = true
		sd.log.Info("no more lookups in this session; the remaining domains are left for a later one",
			"failures_in_a_row", u.failures, "minutes", int(now.Sub(u.first).Minutes()))
		return false
	}
	return true
}

// asked notes how a lookup ended.
func (sd *siteDossier) asked(s et.Session, err error) {
	sd.mu.Lock()
	defer sd.mu.Unlock()

	if u, ok := sd.uses[s.ID()]; !ok {
		return
	} else if err != nil {
		u.failures++
	} else {
		u.failures = 0
	}
}

// pages asks for one page after the other.
func (sd *siteDossier) pages(e *et.Event, name string, subs *stringset.Set) error {
	for page := 1; page <= siteDossierMaxPages; page++ {
		resp, err := sd.request(e, siteDossierPageURL(name, page))
		if err == nil && resp != nil && resp.StatusCode == http.StatusNotFound && page == 1 {
			return nil // the site does not know the domain
		}
		if reason := support.HTTPLookupFailure(resp, err); reason != "" {
			return fmt.Errorf("page %d: %s", page, reason)
		}

		var found bool
		for _, n := range support.ScrapeSubdomainNames(resp.Body) {
			nstr := strings.ToLower(strings.TrimSpace(n))
			if nstr == name || strings.HasSuffix(nstr, "."+name) {
				found = true
			}
			// if the subdomain is not in scope, skip it
			if _, conf := e.Session.Scope().IsAssetInScope(&oamdns.FQDN{Name: nstr}, 0); conf > 0 {
				subs.Insert(nstr)
			}
		}
		// Unknown domains get a 404, so a page without a single name of the
		// domain is something else, such as a block notice.
		if !found {
			return fmt.Errorf("page %d: no names of the domain on the page", page)
		}
		if !siteDossierHasPage(resp.Body, name, page+1) {
			return nil
		}
	}

	sd.log.Info("page limit reached; later names were not fetched",
		"target", name, "pages", siteDossierMaxPages)
	return nil
}

func (sd *siteDossier) request(e *et.Event, url string) (*amasshttp.Response, error) {
	if err := sd.rlimit.Wait(e.Session.Ctx()); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), siteDossierTimeout)
	defer cancel()

	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()
	return amasshttp.RequestWebPage(ctx,
		support.PatientClient(e.Session.Clients().General, siteDossierTimeout), &amasshttp.Request{URL: url})
}

// siteDossierPageURL returns the address of a page, counted from 1. The
// first page has no number; the others carry the position of their first
// name (101, 201, ...). Any other number is answered with HTTP 403.
func siteDossierPageURL(name string, page int) string {
	if page <= 1 {
		return siteDossierURL + name
	}
	return fmt.Sprintf("%s%s/%d", siteDossierURL, name, siteDossierOffset(page))
}

func siteDossierOffset(page int) int {
	return (page-1)*siteDossierPageSize + 1
}

// siteDossierHasPage reports whether the body links to the given page.
func siteDossierHasPage(body, name string, page int) bool {
	re, err := regexp.Compile(fmt.Sprintf(`(?i)/parentdomain/%s/%d\b`,
		regexp.QuoteMeta(name), siteDossierOffset(page)))
	return err == nil && re.MatchString(body)
}

func (sd *siteDossier) store(e *et.Event, names []string) []*dbt.Entity {
	return support.StoreFQDNsWithSource(e.Session, names, sd.source, sd.name, sd.name+"-Handler")
}

func (sd *siteDossier) process(e *et.Event, assets []*dbt.Entity) {
	support.ProcessFQDNsWithSource(e, assets, sd.source)
}
