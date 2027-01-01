// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

// DeclineRegistrarAsRegistrant logs and reports whether the DomainRecord's
// registrant is the registrar that sold the domain, under this or a related
// name ("Acme Japan KK" at the registrar "Acme Corporate Domains, Inc.").
// Registrars register domains in their own name for customers who need a
// local registrant or do not want to be named, so such a record says nothing
// about who the domain belongs to. A registrar's own domains look the same
// and are not expanded from either.
func DeclineRegistrarAsRegistrant(sess et.Session, rec *dbt.Entity, plugin string) bool {
	if sess == nil || rec == nil {
		return false
	}
	dr, ok := rec.Asset.(*oamreg.DomainRecord)
	if !ok {
		return false
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 15*time.Second)
	defer cancel()

	registrants := domainContactOrgs(ctx, sess, rec, "registrant_contact")
	if len(registrants) == 0 {
		return false
	}
	for _, registrar := range domainContactOrgs(ctx, sess, rec, "registrar_contact") {
		for _, registrant := range registrants {
			if sameLeadingWord(registrant.Name, registrar.Name) {
				return Decline(sess, VetoRegistrarProxy, string(rec.Asset.AssetType()), dr.Domain, plugin,
					"registrant", registrant.Name, "registrar", registrar.Name)
			}
		}
	}
	return false
}

func domainContactOrgs(ctx context.Context, sess et.Session, rec *dbt.Entity, label string) []*oamorg.Organization {
	edges, err := sess.DB().OutgoingEdges(ctx, rec, time.Time{}, label)
	if err != nil {
		return nil
	}
	var orgs []*oamorg.Organization
	for _, edge := range edges {
		if edge.ToEntity != nil {
			orgs = append(orgs, contactOrganizations(ctx, sess, edge.ToEntity)...)
		}
	}
	return orgs
}

// sameLeadingWord reports whether two organization names begin with the same
// word of at least three characters, a leading "the" aside.
func sameLeadingWord(a, b string) bool {
	first := func(name string) string {
		words := nameWords(name)
		if len(words) > 1 && words[0] == "the" {
			words = words[1:]
		}
		if len(words) == 0 {
			return ""
		}
		return words[0]
	}
	w := first(a)
	return len([]rune(w)) >= 3 && w == first(b)
}
