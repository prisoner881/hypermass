// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/resolve/utils"
)

type dnsCNAME struct {
	name   string
	plugin *dnsPlugin
	source *et.Source
}

type relAlias struct {
	alias  *dbt.Entity
	target *dbt.Entity
}

func (d *dnsCNAME) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}
	// a reverse DNS name carries only PTR records, which DNS-Reverse looks up
	if support.IsReverseDNSName(fqdn.Name) {
		return nil
	}
	// the name's zone has answered no lookups this session
	if support.ForwardZoneBroken(e.Session, fqdn.Name) {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), "FQDN", "FQDN", d.plugin.name)
	if err != nil {
		return err
	}

	var alias []*relAlias
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, d.source, since) {
		alias = append(alias, d.lookup(e, e.Entity, since)...)
	} else {
		alias = append(alias, d.query(e, e.Entity)...)
	}

	if len(alias) > 0 {
		d.process(e, alias)
		support.AddDNSRecordType(e, int(dns.TypeCNAME))
	}
	return nil
}

func (d *dnsCNAME) lookup(e *et.Event, fqdn *dbt.Entity, since time.Time) []*relAlias {
	var alias []*relAlias

	n, ok := fqdn.Asset.(*oamdns.FQDN)
	if !ok || n == nil {
		return alias
	}

	if assets := d.plugin.lookupWithinTTL(e.Session, fqdn, oam.FQDN, since, oam.BasicDNSRelation, 5); len(assets) > 0 {
		for _, a := range assets {
			alias = append(alias, &relAlias{alias: fqdn, target: a})
		}
	}
	return alias
}

func (d *dnsCNAME) query(e *et.Event, name *dbt.Entity) []*relAlias {
	var alias []*relAlias

	fqdn := name.Asset.(*oamdns.FQDN)
	rr, err := support.PerformQuery(e.Session.Ctx(), fqdn.Name, dns.TypeCNAME)
	d.plugin.recordForward(e, d.name, fqdn.Name, err)
	switch err {
	case nil:
		records, failed := d.store(e, name, rr)
		alias = append(alias, records...)
		if len(records) > 0 && failed.n == 0 {
			support.MarkAssetMonitored(e.Session, name, d.source)
		}
	case support.ErrFailedMaxDNSAttempts:
		e.Session.Log().Warn(err.Error(), "fqdn", fqdn.Name,
			slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
	}

	return alias
}

func (d *dnsCNAME) store(e *et.Event, fqdn *dbt.Entity, rr []dns.RR) ([]*relAlias, *storeFailures) {
	var alias []*relAlias
	failed := &storeFailures{}

	for _, record := range rr {
		if record.Header().Rrtype != dns.TypeCNAME {
			continue
		}

		data := strings.ToLower(strings.TrimSpace((record.(*dns.CNAME)).Target))
		cname, err := storeRecord(e, fqdn, &oamdns.FQDN{Name: utils.RemoveLastDot(data)}, &oamdns.BasicDNSRelation{
			Name: "dns_record",
			Header: oamdns.RRHeader{
				RRType: int(record.Header().Rrtype),
				Class:  int(record.Header().Class),
				TTL:    int(record.Header().Ttl),
			},
		}, d.source)
		if err != nil {
			failed.add(err)
			continue
		}
		alias = append(alias, &relAlias{alias: fqdn, target: cname})
	}

	failed.log(e, fqdn.Asset.Key(), len(alias), d.plugin.name, d.name)
	return alias, failed
}

func (d *dnsCNAME) process(e *et.Event, alias []*relAlias) {
	for _, a := range alias {
		target := a.target.Asset.(*oamdns.FQDN)

		_ = e.Dispatcher.DispatchEvent(&et.Event{
			Name:    target.Name,
			Entity:  a.target,
			Session: e.Session,
		})

		e.Session.Log().Info("relationship discovered", "from", d.plugin.source.Name, "relation",
			"cname_record", "to", target.Name, slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
	}
}
