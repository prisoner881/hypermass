// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"net/http"
	"time"
)

// PatientClient returns a copy of the client that waits up to d for an
// answer. The session's General client stops waiting for the response
// headers after 15 seconds, whatever the request's context allows.
func PatientClient(client *http.Client, d time.Duration) *http.Client {
	c := *client
	c.Timeout = d
	if tr, ok := client.Transport.(*http.Transport); ok {
		tr = tr.Clone()
		tr.ResponseHeaderTimeout = d
		c.Transport = tr
	}
	return &c
}
