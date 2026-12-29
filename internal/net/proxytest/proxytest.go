// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package proxytest provides an HTTP CONNECT proxy for tests.
package proxytest

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// Proxy is an HTTP CONNECT proxy on localhost that records what it is asked
// to connect to.
type Proxy struct {
	URL     string
	mu      sync.Mutex
	targets []string
}

// New starts a proxy. route gives the address to really connect to for a
// requested host:port; "" refuses the request with status 403.
func New(t *testing.T, route func(target string) string) *Proxy {
	t.Helper()

	p := &Proxy{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		p.mu.Lock()
		p.targets = append(p.targets, r.Host)
		p.mu.Unlock()

		addr := route(r.Host)
		if addr == "" {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		up, err := net.Dial("tcp", addr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = up.Close() }()

		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { _, _ = io.Copy(up, c) }()
		_, _ = io.Copy(c, up)
	}))
	t.Cleanup(srv.Close)
	p.URL = srv.URL
	return p
}

// Targets returns the host:port of each request so far, in order.
func (p *Proxy) Targets() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.targets...)
}

// SetEnv sets the proxy variables for the test. Empty values unset them.
func SetEnv(t *testing.T, httpsProxy, noProxy string) {
	t.Helper()
	t.Setenv("HTTPS_PROXY", httpsProxy)
	t.Setenv("https_proxy", httpsProxy)
	t.Setenv("NO_PROXY", noProxy)
	t.Setenv("no_proxy", noProxy)
}
