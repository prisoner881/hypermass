// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

type dnsTXT struct {
	name   string
	plugin *dnsPlugin
	source *et.Source
}

func (d *dnsTXT) check(e *et.Event) error {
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

	if support.HasDNSRecordType(e, int(dns.TypeCNAME)) {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), "FQDN", "FQDN", d.plugin.name)
	if err != nil {
		return err
	}

	var txtRecords []dns.RR
	var props []*oamdns.DNSRecordProperty
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, d.source, since) {
		props = d.lookup(e, e.Entity, since)
	} else {
		txtRecords = d.query(e, e.Entity)
	}

	if len(txtRecords) > 0 || len(props) > 0 {
		d.process(e, e.Entity, txtRecords, props)
		support.AddDNSRecordType(e, int(dns.TypeTXT))
	}
	return nil
}

func (d *dnsTXT) lookup(e *et.Event, fqdn *dbt.Entity, since time.Time) []*oamdns.DNSRecordProperty {
	var props []*oamdns.DNSRecordProperty

	n, ok := fqdn.Asset.(*oamdns.FQDN)
	if !ok || n == nil {
		return props
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 3*time.Second)
	defer cancel()

	if tags, err := e.Session.DB().FindEntityTags(ctx, fqdn, since, "dns_record"); err == nil {
		for _, tag := range tags {
			if prop, ok := tag.Property.(*oamdns.DNSRecordProperty); ok && prop.Header.RRType == int(dns.TypeTXT) {
				props = append(props, prop)
			}
		}
	}

	return props
}

func (d *dnsTXT) query(e *et.Event, name *dbt.Entity) []dns.RR {
	var txtRecords []dns.RR

	fqdn, ok := name.Asset.(*oamdns.FQDN)
	if !ok {
		return txtRecords
	}

	rr, err := support.PerformQuery(e.Session.Ctx(), fqdn.Name, dns.TypeTXT)
	d.plugin.recordForward(e, d.name, fqdn.Name, err)
	switch err {
	case nil:
		txtRecords = append(txtRecords, rr...)
		d.storeAndMark(e, name, rr)
	case support.ErrFailedMaxDNSAttempts:
		e.Session.Log().Warn(err.Error(), "fqdn", fqdn.Name,
			slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
	}

	return txtRecords
}

// storeAndMark marks the lookup as done only once its records are stored: a
// lookup marked first and then not stored completely lost the other records
// and was skipped for the length of the TTL.
func (d *dnsTXT) storeAndMark(e *et.Event, name *dbt.Entity, rr []dns.RR) {
	if failed := d.store(e, name, rr); failed.n == 0 {
		support.MarkAssetMonitored(e.Session, name, d.source)
	}
}

func (d *dnsTXT) store(e *et.Event, fqdn *dbt.Entity, rr []dns.RR) *storeFailures {
	var stored int
	failed := &storeFailures{}

	for _, record := range rr {
		if record.Header().Rrtype != dns.TypeTXT {
			continue
		}

		if err := d.storeTXT(e, fqdn, record.(*dns.TXT)); err != nil {
			failed.add(err)
			continue
		}
		stored++
	}

	failed.log(e, fqdn.Asset.Key(), stored, d.plugin.name, d.name)
	return failed
}

// storeTXT stores one record under a deadline of its own (see storeRecord).
func (d *dnsTXT) storeTXT(e *et.Event, fqdn *dbt.Entity, record *dns.TXT) error {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), support.StoreItemTimeout)
	defer cancel()

	_, err := e.Session.DB().CreateEntityProperty(ctx, fqdn, &oamdns.DNSRecordProperty{
		PropertyName: "dns_record",
		Header: oamdns.RRHeader{
			RRType: int(dns.TypeTXT),
			Class:  int(record.Header().Class),
			TTL:    int(record.Header().Ttl),
		},
		Data: strings.Join(record.Txt, " "),
	})
	return err
}

func (d *dnsTXT) process(e *et.Event, fqdn *dbt.Entity, txtRecords []dns.RR, props []*oamdns.DNSRecordProperty) {
	for _, record := range txtRecords {
		e.Session.Log().Info("TXT record discovered", "fqdn", fqdn.Asset.(*oamdns.FQDN).Name,
			"txt", strings.Join((record.(*dns.TXT)).Txt, " "), slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
	}
	for _, prop := range props {
		e.Session.Log().Info("TXT record discovered", "fqdn", fqdn.Asset.(*oamdns.FQDN).Name,
			"txt", prop.Data, slog.Group("plugin", "name", d.plugin.name, "handler", d.name))
	}
}
