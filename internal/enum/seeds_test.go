// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package enum

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// busyEngine refuses each asset as many times as given.
type busyEngine struct {
	fails map[string]int
	calls map[string]int
	left  time.Duration // the shortest time a call was given
}

func (e *busyEngine) CreateAsset(ctx context.Context, _ uuid.UUID, a oam.Asset) (string, error) {
	if d, ok := ctx.Deadline(); ok && (e.left == 0 || time.Until(d) < e.left) {
		e.left = time.Until(d)
	}
	e.calls[a.Key()]++
	if e.calls[a.Key()] <= e.fails[a.Key()] {
		return "", errors.New("context deadline exceeded")
	}
	return "1", nil
}

// A starting domain that a busy engine did not accept is sent again, and one
// that is lost is reported, with -silent too.
func TestCreateSeeds(t *testing.T) {
	oldDelay, oldOut := seedRetryDelay, errorOutput
	defer func() { seedRetryDelay, errorOutput = oldDelay, oldOut }()
	seedRetryDelay = time.Millisecond
	var out bytes.Buffer
	errorOutput = &out

	e := &busyEngine{fails: map[string]int{"slow.example": 2, "lost.example": 99}, calls: map[string]int{}}
	var assets []oam.Asset
	for _, n := range []string{"good.example", "slow.example", "lost.example", "last.example"} {
		assets = append(assets, &oamdns.FQDN{Name: n})
	}
	if n := createSeeds(e, uuid.New(), assets); n != 3 {
		t.Errorf("%d assets were accepted, want 3", n)
	}
	if e.calls["good.example"] != 1 || e.calls["slow.example"] != 3 || e.calls["lost.example"] != seedAttempts {
		t.Errorf("calls = %v", e.calls)
	}
	if e.left < 20*time.Second {
		t.Errorf("a call was given only %v", e.left)
	}
	if s := out.String(); strings.Count(s, "\n") != 1 || !strings.Contains(s, "lost.example") {
		t.Errorf("reported %q, want one line about lost.example", s)
	}
}
