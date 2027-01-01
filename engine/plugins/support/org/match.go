// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package org

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/org"
)

var acronyms []string = []string{
	"Inc",
	"inc",
	"INC",
	"incorporated",
	"Incorporated",
	"INCORPORATED",
	"Co",
	"co",
	"CO",
	"LLC",
	"Llc",
	"llc",
	"LTD",
	"Ltd",
	"ltd",
	"PLC",
	"Plc",
	"plc",
	"SA",
	"sa",
	`S\.A\.`,
	`s\.a\.`,
	"AG",
	"ag",
	"GmbH",
	"gmbh",
	"AB",
	"Ab",
	"ab",
	"Oy",
	"OY",
	"oy",
	"ECI",
	"eci",
	"SARL",
	`SA\sRL`,
	"sarl",
	`sa\srl`,
	`S\.A\.R\.L`,
	`S\.A\.\sR\.L`,
	`s\.a\.r\.l`,
	`s\.a\.\sr\.l`,
}

// ExtractBrandName extracts the brand name from a given organization name.
func ExtractBrandName(name string) string {
	start := `([a-zA-Z0-9]{1}[\sa-zA-Z0-9.\-']+)([,\s]{1,3})`
	exp := start + "(" + strings.Join(acronyms, "|") + `)?([.,\s]{0,3})$`
	re := regexp.MustCompile(exp)

	matches := re.FindStringSubmatch(name)
	if len(matches) < 5 {
		return name
	}
	return strings.TrimSpace(matches[1])
}

// NameMatch checks if the provided organization entity has any of the given
// names. The first list holds those that are equal, and the second those that
// differ in the legal form, punctuation or accents only (see SameName).
func NameMatch(sess et.Session, orgent *dbt.Entity, names []string) ([]string, []string, bool) {
	var exact, partial []string

	id := LoadIdentity(sess, orgent)
	if id == nil {
		return exact, partial, false
	}

	for _, name := range names {
		if name == "" {
			continue
		}
		known := id.trustedNames()
		if hasFold(known, name) {
			exact = append(exact, name)
			continue
		}
		for _, have := range known {
			if SameName(have, name) {
				partial = append(partial, name)
				break
			}
		}
	}

	return exact, partial, len(exact)+len(partial) > 0
}

func orgsWithSameNames(sess et.Session, names []string) ([]*dbt.Entity, error) {
	var idents []*dbt.Entity
	ctx, cancel := context.WithTimeout(sess.Ctx(), 2*time.Minute)
	defer cancel()

	for _, n := range names {
		if n == "" {
			continue
		}
		name := strings.ToLower(n)

		// check for known organization name identifiers
		if assets, err := sess.DB().FindEntitiesByContent(ctx, oam.Identifier, time.Time{}, 0, dbt.ContentFilters{
			"unique_id": fmt.Sprintf("%s:%s", general.OrganizationName, name),
		}); err == nil {
			for _, a := range assets {
				if _, ok := a.Asset.(*general.Identifier); ok {
					idents = append(idents, a)
				}
			}
		}

		// check for known legal name identifiers
		if assets, err := sess.DB().FindEntitiesByContent(ctx, oam.Identifier, time.Time{}, 0, dbt.ContentFilters{
			"unique_id": fmt.Sprintf("%s:%s", general.LegalName, name),
		}); err == nil {
			for _, a := range assets {
				if _, ok := a.Asset.(*general.Identifier); ok {
					idents = append(idents, a)
				}
			}
		}
	}

	var orgents []*dbt.Entity
	for _, ident := range idents {
		if edges, err := sess.DB().IncomingEdges(ctx, ident, time.Time{}, "id"); err == nil {
			for _, edge := range edges {
				if a, err := sess.DB().FindEntityById(ctx, edge.FromEntity.ID); err == nil && a != nil {
					if _, ok := a.Asset.(*org.Organization); ok {
						orgents = append(orgents, a)
					}
				}
			}
		}
	}

	if len(orgents) == 0 {
		return nil, errors.New("no matching organizations were found")
	}
	return orgents, nil
}
