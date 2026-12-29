// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package whois

import (
	"strings"

	"golang.org/x/net/publicsuffix"
)

// centralNicSuffixes are the zones on the private section of the Public
// Suffix List whose owner sells registrations below them, as a TLD registry
// does. example.uk.com can be a company's own registered domain, unlike a
// host below cloudfront.net. CentralNic runs the registry for all of them,
// so the TLD's own registry (Verisign for .com) knows nothing about the
// names. Sources: the private section's entries submitted by CentralNic, and
// the WHOIS server lists of github.com/weppos/whois and
// github.com/rfc1036/whois.
var centralNicSuffixes = map[string]struct{}{
	"ae.org":     {},
	"africa.com": {},
	"br.com":     {},
	"cn.com":     {},
	"co.com":     {},
	"com.de":     {},
	"com.se":     {},
	"de.com":     {},
	"eu.com":     {},
	"gb.net":     {},
	"hu.net":     {},
	"in.net":     {},
	"jp.net":     {},
	"jpn.com":    {},
	"mex.com":    {},
	"ru.com":     {},
	"sa.com":     {},
	"se.net":     {},
	"uk.com":     {},
	"uk.net":     {},
	"us.com":     {},
	"us.org":     {},
	"za.bz":      {},
	"za.com":     {},
}

const (
	centralNicWHOIS = "whois.centralnic.com"
	// followed by the suffix (centralnicregistry.com/support/information/rdap)
	centralNicRDAP = "https://rdap.centralnic.com/"
)

// centralNicSuffix returns the CentralNic suffix the name is registered
// under, or "" when there is none.
func centralNicSuffix(name string) string {
	suffix, icann := publicsuffix.PublicSuffix(strings.ToLower(name))
	if icann {
		return ""
	}
	if _, found := centralNicSuffixes[suffix]; !found {
		return ""
	}
	return suffix
}

// isRegisteredDomain reports whether the lowercase name is one a domain
// registry can have a record of: a single label below a public suffix that
// takes registrations.
//
// The Public Suffix List also has a private section, where companies list
// zones they hand out names under (us-east-2.compute.amazonaws.com,
// cloudfront.net). A name below one of those is a customer's host, not a
// registration, so the registry can only answer "not found". Such names are
// skipped, except below centralNicSuffixes. A zone that is itself on the
// private section (cloudfront.net) is skipped too: it is registered, but it
// belongs to the provider, and the session scope does not accept it either.
//
// PublicSuffix returns icann = false for a TLD that is not on the list too,
// but then the suffix is a single label. Those names are still looked up,
// because the TLD may be newer than the list.
func isRegisteredDomain(name string) bool {
	suffix, icann := publicsuffix.PublicSuffix(name)
	if !icann && strings.Contains(suffix, ".") && centralNicSuffix(name) == "" {
		return false
	}

	dom, err := publicsuffix.EffectiveTLDPlusOne(name)
	return err == nil && dom == name
}
