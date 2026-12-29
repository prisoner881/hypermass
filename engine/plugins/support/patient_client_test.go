// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The General client gives up on the response headers long before a queued
// request gets its turn; the copy must wait and must not change the original.
func TestPatientClientWaitsForSlowHeaders(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
	}))
	defer ts.Close()

	tr := &http.Transport{ResponseHeaderTimeout: 50 * time.Millisecond, DisableKeepAlives: true}
	general := &http.Client{Transport: tr, Timeout: 100 * time.Millisecond}

	resp, err := PatientClient(general, 10*time.Second).Get(ts.URL)
	if err != nil {
		t.Fatalf("the patient client gave up: %v", err)
	}
	_ = resp.Body.Close()
	if resp, err := general.Get(ts.URL); err == nil {
		_ = resp.Body.Close()
		t.Error("the general client's timeouts were changed")
	}
}
