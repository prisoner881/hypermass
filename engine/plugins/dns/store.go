// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"errors"
	"log/slog"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/general"
)

var errNothingStored = errors.New("the database returned no entity")

// storeRecord stores what one DNS record points to and the relation to it,
// under a deadline of its own. One deadline for a whole answer (5 seconds
// for the NS and MX records of a zone) ran out while the database was busy,
// and every record after that was dropped as "context deadline exceeded".
func storeRecord(e *et.Event, from *dbt.Entity, to oam.Asset, rel oam.Relation, src *et.Source) (*dbt.Entity, error) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), support.StoreItemTimeout)
	defer cancel()

	ent, err := e.Session.DB().CreateAsset(ctx, to)
	if err != nil {
		return nil, err
	}
	if ent == nil {
		return nil, errNothingStored
	}

	edge, err := e.Session.DB().CreateEdge(ctx, &dbt.Edge{Relation: rel, FromEntity: from, ToEntity: ent})
	if err != nil {
		return nil, err
	}
	if edge == nil {
		return nil, errNothingStored
	}

	_, _ = e.Session.DB().CreateEdgeProperty(ctx, edge, &general.SourceProperty{
		Source:     src.Name,
		Confidence: src.Confidence,
	})
	return ent, nil
}

// storeFailures counts the records of one answer that were not stored. A
// lookup with failures is not marked as done, so it is repeated instead of
// skipped for the length of the TTL.
type storeFailures struct {
	n     int
	first error
}

func (f *storeFailures) add(err error) {
	if f.n++; f.first == nil {
		f.first = err
	}
}

// log reports the failures of an answer in one line.
func (f *storeFailures) log(e *et.Event, name string, stored int, plugin, handler string) {
	if f.n > 0 {
		e.Session.Log().Error("failed to store DNS records", "fqdn", name, "failed", f.n, "stored", stored,
			"error", f.first.Error(), slog.Group("plugin", "name", plugin, "handler", handler))
	}
}
