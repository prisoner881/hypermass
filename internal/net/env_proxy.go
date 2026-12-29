// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"time"

	"golang.org/x/net/http/httpproxy"
)

// EnvProxy returns the proxy that HTTPS_PROXY names for a connection to
// addr (host:port), or nil when the connection is to be made directly:
// HTTPS_PROXY is not set, or NO_PROXY covers the address. These are the
// rules the engine's HTTP clients follow for https URLs.
func EnvProxy(addr string) (*url.URL, error) {
	return httpproxy.FromEnvironment().ProxyFunc()(&url.URL{Scheme: "https", Host: addr})
}

// NewEnvProxyDialContext returns a DialContext for passive lookups that are
// not HTTP, such as port-43 WHOIS. It tunnels through the EnvProxy of the
// address, and uses direct when there is none. A proxy that is unusable or
// refuses the connection is an error; it never falls back to direct.
//
// It is unrelated to the active egress profile, which has its own proxy.
func NewEnvProxyDialContext(direct DialContext, timeout time.Duration) DialContext {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		u, err := EnvProxy(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid HTTPS_PROXY: %w", err)
		}
		if u == nil {
			return direct(ctx, network, addr)
		}

		dial, err := buildProxyDialContext(u, timeout)
		if err != nil {
			return nil, fmt.Errorf("invalid HTTPS_PROXY: %w", err)
		}

		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, fmt.Errorf("via HTTPS_PROXY: %w", err)
		}
		return conn, nil
	}
}
