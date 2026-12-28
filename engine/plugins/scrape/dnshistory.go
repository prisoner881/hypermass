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
	"strings"
	"time"

	"github.com/caffix/stringset"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/time/rate"
)

type dnsHistory struct {
	name   string
	fmtstr string
	log    *slog.Logger
	rlimit *rate.Limiter
	source *et.Source
}

func NewDNSHistory() et.Plugin {
	limit := rate.Every(2 * time.Second)

	return &dnsHistory{
		name:   "DNSHistory",
		fmtstr: "https://dnshistory.org/subdomains/%d/%s",
		rlimit: rate.NewLimiter(limit, 1),
		source: &et.Source{
			Name:       "DNSHistory",
			Confidence: 60,
		},
	}
}

func (d *dnsHistory) Name() string {
	return d.name
}

func (d *dnsHistory) Start(r et.Registry) error {
	d.log = r.Log().WithGroup("plugin").With("name", d.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       d,
		Name:         d.name + "-Handler",
		Position:     34,
		Exclusive:    true,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   []string{string(oam.FQDN)},
		EventType:    oam.FQDN,
		Callback:     d.check,
	}); err != nil {
		return err
	}

	d.log.Info("Plugin started")
	return nil
}

func (d *dnsHistory) Stop() {
	d.log.Info("Plugin stopped")
}

func (d *dnsHistory) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}

	if !support.HasSLDInScope(e) {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.FQDN), d.name)
	if err != nil {
		return err
	}

	var names []*dbt.Entity
	if !support.AssetMonitoredWithinTTL(e.Session, e.Entity, d.source, since) {
		names, err = d.query(e, fqdn.Name)
		if err == nil {
			support.MarkAssetMonitored(e.Session, e.Entity, d.source)
		} else if e.Session.Ctx().Err() == nil {
			support.LogLookupFailure(d.log, d.name, fqdn.Name, err.Error())
		}
	}

	if len(names) > 0 {
		d.process(e, names)
	}
	return nil
}

// errDNSHistoryHomePage is the site's answer while it is closed: every
// page redirects to the home page, which says so with HTTP 200.
var errDNSHistoryHomePage = errors.New("redirected to the home page")

// query returns the stored names for the domain. An error means that the
// site did not answer; check() marks the name monitored only when there is
// none. Names from the pages before a failure are returned with the error.
func (d *dnsHistory) query(e *et.Event, name string) ([]*dbt.Entity, error) {
	subs := stringset.New()
	defer subs.Close()

	err := d.fetch(e, name, subs)
	return d.store(e, subs.Slice()), err
}

// fetch walks the domain's pages and adds the in-scope names to subs.
func (d *dnsHistory) fetch(e *et.Event, name string, subs *stringset.Set) error {
	for i := 1; i < 20; i++ {
		resp, err := d.request(e, fmt.Sprintf(d.fmtstr, i, name))
		if err == nil && resp != nil && resp.StatusCode == http.StatusNotFound && i > 1 {
			return nil // past the last page
		}
		if reason := support.HTTPLookupFailure(resp, err); reason != "" {
			return fmt.Errorf("page %d: %s", i, reason)
		}

		// A page that scrapes no names at all is empty or past the end of
		// pagination; later pages will not have more. Test scraped names,
		// not in-scope names: a page full of out-of-scope or duplicate
		// names is still a working page.
		scraped := support.ScrapeSubdomainNames(resp.Body)
		if len(scraped) == 0 {
			return nil
		}

		for _, n := range scraped {
			nstr := strings.ToLower(strings.TrimSpace(n))
			// if the subdomain is not in scope, skip it
			if _, conf := e.Session.Scope().IsAssetInScope(&oamdns.FQDN{Name: nstr}, 0); conf > 0 {
				subs.Insert(nstr)
			}
		}
	}
	return nil
}

func (d *dnsHistory) request(e *et.Event, url string) (*amasshttp.Response, error) {
	if err := d.rlimit.Wait(e.Session.Ctx()); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()
	return amasshttp.RequestWebPage(ctx,
		refuseHomePage(e.Session.Clients().General), &amasshttp.Request{URL: url})
}

// refuseHomePage returns a copy of the client that fails on a redirect to a
// site's home page and follows any other.
func refuseHomePage(client *http.Client) *http.Client {
	c := *client
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Path == "" || req.URL.Path == "/" {
			return errDNSHistoryHomePage
		}
		if client.CheckRedirect != nil {
			return client.CheckRedirect(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &c
}

func (d *dnsHistory) store(e *et.Event, names []string) []*dbt.Entity {
	return support.StoreFQDNsWithSource(e.Session, names, d.source, d.name, d.name+"-Handler")
}

func (d *dnsHistory) process(e *et.Event, assets []*dbt.Entity) {
	support.ProcessFQDNsWithSource(e, assets, d.source)
}
