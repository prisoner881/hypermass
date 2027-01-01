// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package org

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode"

	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"golang.org/x/text/runes"
	"golang.org/x/text/transform"
	"golang.org/x/text/unicode/norm"
)

// registrationIDType is the type of the identifiers that hold an
// organization's number in its national company register.
const registrationIDType = "registration_id"

// legalForms are the words that only say what kind of company a name belongs
// to. They are ignored at the end of a name.
var legalForms = map[string]struct{}{}

// beforeLegalForm are words that belong to the legal form when one follows:
// "Prefect & Co.", "Services Private Limited".
var beforeLegalForm = map[string]struct{}{}

func init() {
	for _, w := range strings.Fields(`inc incorporated corp corporation co company companies
		llc llp lllp lp ltd limited plc pbc pllc pvt pte pty
		sa sas sasu sarl rl srl sl slu spa sapi cv ltda eireli
		ag gmbh mbh kg kgaa ohg ug se ab oy oyj as asa aps
		bv nv vof cvba sprl bvba kft zrt nyrt doo dd sro zoo spzoo
		kk gk bhd sdn tbk jsc pjsc ojsc ooo oao zao pao`) {
		legalForms[w] = struct{}{}
	}
	for _, w := range strings.Fields("and und et y e private public proprietary") {
		beforeLegalForm[w] = struct{}{}
	}
}

// nameCore returns the words of a name that tell one organization from
// another: lower case, without accents, punctuation, a leading article and
// the legal form at its end. Countries and generic words stay, because they
// are often all that tells two companies of one group apart.
func nameCore(name string) []string {
	t := transform.Chain(norm.NFKD, runes.Remove(runes.In(unicode.Mn)), norm.NFKC)
	s, _, err := transform.String(t, name)
	if err != nil {
		s = name
	}

	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		case r == '.' || r == '\'' || r == '’':
			// "L.L.C." is one word, "drift.com" is compared as "driftcom"
		case r == '&' || r == '+':
			b.WriteString(" and ")
		default:
			b.WriteByte(' ')
		}
	}

	// letters that stand alone belong together: "s a r l", "l l c"
	var words []string
	single := false
	for _, w := range strings.Fields(b.String()) {
		one := len([]rune(w)) == 1
		if one && single {
			words[len(words)-1] += w
		} else {
			words = append(words, w)
		}
		single = one
	}

	core := words
	if len(core) > 1 && core[0] == "the" {
		core = core[1:]
	}
	stripped := false
	for len(core) > 0 {
		last := core[len(core)-1]
		_, found := legalForms[last]
		if !found && stripped {
			_, found = beforeLegalForm[last]
		}
		if !found {
			break
		}
		stripped = true
		core = core[:len(core)-1]
	}
	if len(core) == 0 {
		return words // nothing but legal forms: compare it as it is
	}
	return core
}

// SameName reports whether two names are those of the same organization:
// equal except for upper and lower case, accents, punctuation, spaces and the
// legal form. It is deliberately not a similarity: "Acme India Services
// Private Limited" and "Umbrella Stark India Services Private Limited" are
// more than 85% alike, and a shared record then collects ever more companies.
func SameName(a, b string) bool {
	ca, cb := strings.Join(nameCore(a), ""), strings.Join(nameCore(b), "")
	return ca != "" && ca == cb
}

// ExtendsName reports whether name is the brand followed by further words,
// such as "Wayne-Kent International Inc." for "Wayne-Kent". That
// alone is no proof, since subsidiaries are named the same way.
func ExtendsName(name, brand string) bool {
	cn, cb := nameCore(name), nameCore(brand)
	return len(cb) > 0 && len(cn) > len(cb) && slices.Equal(cn[:len(cb)], cb)
}

// Identity is what the asset database knows about who an organization is.
type Identity struct {
	Name   string   // the name it was created with, which never changes
	Names  []string // all the names and legal names, including Name
	RegIDs []string // numbers in company registers
	LEIs   []string // Legal Entity Identifiers
}

// LoadIdentity reads the identity of an organization.
func LoadIdentity(sess et.Session, orgent *dbt.Entity) *Identity {
	if orgent == nil {
		return nil
	}
	o, ok := orgent.Asset.(*oamorg.Organization)
	if !ok {
		return nil
	}

	id := &Identity{Name: o.Name}
	id.Names = addFold(id.Names, o.Name)
	id.Names = addFold(id.Names, o.LegalName)
	id.RegIDs = addFold(id.RegIDs, regKey(o.RegistrationID))

	ctx, cancel := context.WithTimeout(sess.Ctx(), time.Minute)
	defer cancel()

	edges, err := sess.DB().OutgoingEdges(ctx, orgent, time.Time{}, "id")
	if err != nil {
		return id
	}
	for _, edge := range edges {
		a, err := sess.DB().FindEntityById(ctx, edge.ToEntity.ID)
		if err != nil || a == nil {
			continue
		}
		ident, ok := a.Asset.(*general.Identifier)
		if !ok {
			continue
		}
		switch ident.Type {
		case general.OrganizationName, general.LegalName:
			id.Names = addFold(id.Names, ident.ID)
		case registrationIDType:
			id.RegIDs = addFold(id.RegIDs, regKey(ident.ID))
		case general.LEICode:
			id.LEIs = addFold(id.LEIs, ident.ID)
		}
	}
	return id
}

// Mixed reports whether several companies were stored as this one: a company
// has one LEI and one registration number. Nothing collected on a mixed
// organization can be trusted, except for the name it was created with.
func (id *Identity) Mixed() bool {
	return id != nil && (len(id.LEIs) > 1 || len(id.RegIDs) > 1)
}

// trustedNames returns the names that are certainly the organization's own.
func (id *Identity) trustedNames() []string {
	if id.Mixed() {
		return []string{id.Name}
	}
	return id.Names
}

// matcher decides whether stored organizations can be the one described.
type matcher struct {
	sess  et.Session
	names []string
	regID string
	lei   string
	known map[string]*Identity
}

func newMatcher(sess et.Session, o *oamorg.Organization, lei string) *matcher {
	m := &matcher{sess: sess, regID: regKey(o.RegistrationID), lei: lei, known: make(map[string]*Identity)}
	m.names = addFold(m.names, o.Name)
	m.names = addFold(m.names, o.LegalName)
	return m
}

func (m *matcher) identity(ent *dbt.Entity) *Identity {
	id, found := m.known[ent.ID]
	if !found {
		id = LoadIdentity(m.sess, ent)
		m.known[ent.ID] = id
	}
	return id
}

// possible reports whether nothing contradicts that a stored organization,
// found by something the two have in common, is the one described. Another
// LEI or registration number does, and so does a different name when the
// stored organization is a mixture of companies.
func (m *matcher) possible(ent *dbt.Entity) bool {
	id := m.identity(ent)
	if id == nil {
		return false
	}
	if m.lei != "" && len(id.LEIs) > 0 && !hasFold(id.LEIs, m.lei) {
		return false
	}
	if m.regID != "" && len(id.RegIDs) > 0 && !hasFold(id.RegIDs, m.regID) {
		return false
	}
	return !id.Mixed() || m.sameName(ent)
}

// sameName reports whether the stored organization has one of the names.
func (m *matcher) sameName(ent *dbt.Entity) bool {
	id := m.identity(ent)
	if id == nil {
		return false
	}
	for _, have := range id.trustedNames() {
		for _, want := range m.names {
			if SameName(have, want) {
				return true
			}
		}
	}
	return false
}

// matches is for organizations found in the neighborhood only: the name has
// to be the same, and nothing may contradict it.
func (m *matcher) matches(ent *dbt.Entity) bool {
	return m.sameName(ent) && m.possible(ent)
}

// regKey reduces a registration number to its letters and digits, as the
// sources write "HRB 1234" and "HRB1234".
func regKey(id string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, id)
}

func hasFold(list []string, s string) bool {
	return slices.ContainsFunc(list, func(v string) bool { return strings.EqualFold(v, s) })
}

func addFold(list []string, s string) []string {
	if s == "" || hasFold(list, s) {
		return list
	}
	return append(list, s)
}
