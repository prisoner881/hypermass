// Copyright (c) by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/time/rate"
)

const (
	// crtshTimeout is how long a lookup may take: crt.sh often needs far
	// more than the General client's 15 seconds.
	crtshTimeout = 2 * time.Minute
	// crtshInterval keeps to 5 requests per minute, the per-IP limit that
	// crt.sh's operator gave in 2023.
	crtshInterval = 12 * time.Second
	// crtshMaxInFlight is the most lookups waiting on crt.sh at once, across
	// all sessions of the engine. The pacing alone would allow about 10.
	crtshMaxInFlight = 5
)

type crtsh struct {
	name   string
	log    *slog.Logger
	rlimit *rate.Limiter
	source *et.Source
	// slots holds one token per request in flight.
	slots chan struct{}
}

func NewCrtsh() et.Plugin {
	return &crtsh{
		name:   "crt.sh",
		rlimit: rate.NewLimiter(rate.Every(crtshInterval), 1),
		slots:  make(chan struct{}, crtshMaxInFlight),
		source: &et.Source{
			// Was "HackerTarget". That name is hackertarget.go's own
			// source, and et.Source.Name is what MarkAssetMonitored
			// writes as the last_monitored value and what
			// StoreFQDNsWithSource writes as the SourceProperty. The
			// collision put both plugins in a single TTL slot: whichever
			// ran first marked it and the other skipped its query, and a
			// failed crt.sh call still burned the slot for both, because
			// check() marks regardless of query outcome. Measured at
			// 153:1 in crt.sh's favor, so HackerTarget was effectively
			// dark and its findings were filed under the wrong source.
			Name:       "crt.sh",
			Confidence: 100,
		},
	}
}

func (c *crtsh) Name() string {
	return c.name
}

func (c *crtsh) Start(r et.Registry) error {
	c.log = r.Log().WithGroup("plugin").With("name", c.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin: c,
		Name:   c.name + "-Handler",
		// Alone at its position: in a shared one, a slow lookup would hold
		// up the other sources and every scope domain queued behind it.
		Position:     23,
		Exclusive:    true,
		MaxInstances: crtshMaxInFlight,
		Transforms:   []string{string(oam.FQDN)},
		EventType:    oam.FQDN,
		Callback:     c.check,
	}); err != nil {
		return err
	}

	c.log.Info("Plugin started")
	return nil
}

func (c *crtsh) Stop() {
	c.log.Info("Plugin stopped")
}

func (c *crtsh) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}

	if !support.HasSLDInScope(e) {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.FQDN), c.name)
	if err != nil {
		return err
	}

	var names []*dbt.Entity
	if !support.AssetMonitoredWithinTTL(e.Session, e.Entity, c.source, since) {
		var completed bool
		names, completed = c.query(e, fqdn.Name)
		if completed {
			support.MarkAssetMonitored(e.Session, e.Entity, c.source)
		}
	}

	if len(names) > 0 {
		c.process(e, names)
	}
	return nil
}

// query reports whether crt.sh answered; check() marks the name monitored
// only then (see support.HTTPLookupFailure).
func (c *crtsh) query(e *et.Event, name string) ([]*dbt.Entity, bool) {
	resp, err := c.request(e, name)
	if reason := support.HTTPLookupFailure(resp, err); reason != "" {
		if e.Session.Ctx().Err() == nil {
			support.LogLookupFailure(c.log, c.name, name, reason)
		}
		return nil, false
	}

	var result struct {
		Certs []struct {
			Names string `json:"name_value"`
		} `json:"certs"`
	}
	if err := json.Unmarshal([]byte("{\"certs\":"+resp.Body+"}"), &result); err != nil {
		support.LogLookupFailure(c.log, c.name, name, "undecodable response: "+err.Error())
		return nil, false
	}

	var names []string
	for _, cert := range result.Certs {
		for _, n := range strings.Split(cert.Names, "\n") {
			nstr := strings.ToLower(strings.TrimSpace(amassdns.RemoveAsteriskLabel(n)))
			// if the subdomain is not in scope, skip it
			if _, conf := e.Session.Scope().IsAssetInScope(&oamdns.FQDN{Name: nstr}, 0); conf > 0 {
				names = append(names, nstr)
			}
		}
	}

	return c.store(e, names), true
}

// request takes a slot, waits its turn and asks crt.sh. The timeout starts
// only when the request is sent.
func (c *crtsh) request(e *et.Event, name string) (*amasshttp.Response, error) {
	select {
	case <-e.Session.Ctx().Done():
		return nil, e.Session.Ctx().Err()
	case c.slots <- struct{}{}:
	}
	defer func() { <-c.slots }()

	if err := c.rlimit.Wait(e.Session.Ctx()); err != nil {
		return nil, err
	}

	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), crtshTimeout)
	defer cancel()
	return amasshttp.RequestWebPage(ctx,
		support.PatientClient(e.Session.Clients().General, crtshTimeout), &amasshttp.Request{
			URL: "https://crt.sh/?CN=" + name + "&output=json&exclude=expired",
		})
}

func (c *crtsh) store(e *et.Event, names []string) []*dbt.Entity {
	return support.StoreFQDNsWithSource(e.Session, names, c.source, c.name, c.name+"-Handler")
}

func (c *crtsh) process(e *et.Event, assets []*dbt.Entity) {
	support.ProcessFQDNsWithSource(e, assets, c.source)
}
