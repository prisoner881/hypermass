// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package org

import "testing"

func TestSameName(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want bool
	}{
		// the same company, written differently
		{"Globex Corporation", "globex", true},
		{"Google LLC", "Google, Inc.", true},
		{"Initech India Private Limited", "INITECH INDIA PVT. LTD.", true},
		{"Arthur J. Prefect & Co.", "Arthur J Prefect", true},
		{"Société Exemplaire S.A.", "Societe Exemplaire", true},
		{"Example S.à r.l.", "Example SARL", true},
		{"The Example Group, Inc.", "Example Group", true},
		{"Wayne-Kent", "Wayne Kent", true},
		{"J.P. Example", "JP Example", true},
		{"株式会社例", "株式会社例", true},
		// different companies whose names are alike
		{"Acme India Services Private Limited", "Umbrella Stark India Services Private Limited", false},
		{"Hooli Process", "Hooli Process Paints (India) Private Limited", false},
		{"Initech SE", "Initech India Private Limited", false},
		{"Globex Corporation", "Globexia Bank", false},
		{"Umbrella Stark Fund Services (UK) Limited", "Umbrella Stark Fund Services (Cayman) Ltd.", false},
		{"On behalf of kitche.co owner", "On behalf of crayon.co owner", false},
		// nothing but legal forms, or nothing at all
		{"Co.", "Inc.", false},
		{"Co.", "co", true},
		{"", "", false},
		{"--", "..", false},
		// these words are a legal form only in front of another one
		{"First Example Private", "First Example", false},
	} {
		if got := SameName(tt.a, tt.b); got != tt.want {
			t.Errorf("SameName(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestExtendsName(t *testing.T) {
	if !ExtendsName("Wayne-Kent International Inc.", "wayne-kent") {
		t.Error("the longer legal name was not recognized")
	}
	for _, n := range []string{"Wayne-Kent, Inc.", "Waynes Kent International", "Kent"} {
		if ExtendsName(n, "wayne-kent") {
			t.Errorf("%q does not extend the name", n)
		}
	}
}
