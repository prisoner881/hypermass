// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package enum

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/google/uuid"
	oam "github.com/owasp-amass/open-asset-model"
)

// sessionTimeout is how long the engine may take to open a session. It checks
// the active-traffic proxy (up to 10 s by itself) and connects to the asset
// database first; with the former limit of 10 s, an enumeration ended before
// it began when either one was busy.
const sessionTimeout = 90 * time.Second

const (
	seedAttempts = 3
	seedTimeout  = 30 * time.Second // per attempt
)

var seedRetryDelay = 2 * time.Second

// errorOutput receives the errors that must be seen even with -silent.
var errorOutput io.Writer = os.Stderr

// reportError prints an error that ends the enumeration or makes its results
// incomplete. -silent mutes color.Error, and left the caller with nothing
// but an exit code, or not even that.
func reportError(format string, args ...any) {
	_, _ = fmt.Fprintf(errorOutput, format, args...)
}

type assetCreator interface {
	CreateAsset(ctx context.Context, token uuid.UUID, asset oam.Asset) (string, error)
}

// createSeeds hands the assets of the scope to the engine and returns how
// many it accepted. Each one starts a part of the enumeration, so one that
// the engine did not accept in time is sent again (storing an asset twice is
// harmless), and one that is lost for good is reported.
func createSeeds(c assetCreator, token uuid.UUID, assets []oam.Asset) int {
	var count int
	for _, a := range assets {
		var err error
		for n := 1; n <= seedAttempts; n++ {
			if n > 1 {
				time.Sleep(seedRetryDelay)
			}
			ctx, cancel := context.WithTimeout(context.Background(), seedTimeout)
			_, err = c.CreateAsset(ctx, token, a)
			cancel()
			if err == nil {
				count++
				break
			}
		}
		if err != nil {
			reportError("The enumeration does not start from %s: the engine did not accept it: %v\n", a.Key(), err)
		}
	}
	return count
}
