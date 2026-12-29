// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net_test

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	"github.com/owasp-amass/amass/v5/internal/net/proxytest"
)

func TestEnvProxyDialContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen on localhost: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "hello")
			_ = c.Close()
		}
	}()

	p := proxytest.New(t, func(target string) string {
		if target == "refused.test:43" {
			return ""
		}
		return ln.Addr().String()
	})

	errDirect := errors.New("direct dial")
	dial := amassnet.NewEnvProxyDialContext(func(context.Context, string, string) (net.Conn, error) {
		return nil, errDirect
	}, 5*time.Second)

	for _, c := range []struct {
		name, proxy, noProxy, addr string
		direct                     bool
		errText                    string
	}{
		{"no proxy set", "", "", "whois.test:43", true, ""},
		{"proxy set", p.URL, "", "whois.test:43", false, ""},
		{"excluded by NO_PROXY", p.URL, "whois.test", "whois.test:43", true, ""},
		{"other host in NO_PROXY", p.URL, "other.test", "whois.test:43", false, ""},
		{"refused by the proxy", p.URL, "", "refused.test:43", false, "403"},
		{"proxy unreachable", "http://127.0.0.1:1", "", "whois.test:43", false, "via HTTPS_PROXY"},
		{"unsupported proxy", "ftp://127.0.0.1:1", "", "whois.test:43", false, "invalid HTTPS_PROXY"},
	} {
		t.Run(c.name, func(t *testing.T) {
			proxytest.SetEnv(t, c.proxy, c.noProxy)
			conn, err := dial(context.Background(), "tcp", c.addr)
			if got := errors.Is(err, errDirect); got != c.direct {
				t.Fatalf("dialed directly = %v (%v), want %v", got, err, c.direct)
			}
			if c.direct {
				return
			}
			if c.errText != "" {
				if err == nil || !strings.Contains(err.Error(), c.errText) {
					t.Fatalf("got error %v, want one containing %q", err, c.errText)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if b, _ := io.ReadAll(conn); string(b) != "hello" {
				t.Errorf("read %q through the proxy, want hello", b)
			}
		})
	}
}
