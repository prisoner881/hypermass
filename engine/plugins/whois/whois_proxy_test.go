// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package whois

import (
	"bufio"
	"io"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/net/proxytest"
)

// Every server the WHOIS client asks, the registrar it is referred to
// included, is reached through the proxy.
func TestWHOISQueryUsesEnvProxy(t *testing.T) {
	replies := map[string]string{
		"whois.iana.org:43":       "refer: whois.registry.test\n",
		"whois.registry.test:43":  "Domain Name: EXAMPLE.COM\nRegistrar WHOIS Server: whois.registrar.test\n",
		"whois.registrar.test:43": "Registrant Name: from the registrar\n",
	}
	addrs := make(map[string]string)
	for target, reply := range replies {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Skipf("cannot listen on localhost: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		addrs[target] = ln.Addr().String()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_, _ = bufio.NewReader(c).ReadString('\n')
				_, _ = io.WriteString(c, reply)
				_ = c.Close()
			}
		}()
	}

	p := proxytest.New(t, func(target string) string { return addrs[target] })
	proxytest.SetEnv(t, p.URL, "")

	resp, err := whoisQuery("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp, "from the registrar") {
		t.Errorf("the registrar's reply is missing: %q", resp)
	}
	want := []string{"whois.iana.org:43", "whois.registry.test:43", "whois.registrar.test:43"}
	if got := p.Targets(); !slices.Equal(got, want) {
		t.Errorf("proxy was asked for %v, want %v", got, want)
	}
}
