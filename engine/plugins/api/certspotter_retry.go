// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
)

// When CertSpotter refuses a request, every domain that comes up during the
// Retry-After time would miss its only turn in the session. Those domains are
// held here and retried afterwards. The handler returns at once, so waiting
// takes no pipeline slot and holds up no other source; one goroutine per
// session does the waiting. The held domains count as unfinished work
// (SessionStats.AddHeld), so that the session does not end before the retry.

const (
	// certSpotterMaxWait bounds how long one session waits in total, so that
	// a used-up quota cannot keep it open. It must stay well below
	// oam_enum's no-progress timeout (30 minutes by default).
	certSpotterMaxWait = 15 * time.Minute
	// certSpotterMinWait is the shortest wait after a refusal. Several
	// engines can share one key, and a very short Retry-After would
	// otherwise turn the wait into a series of refused requests.
	certSpotterMinWait = 30 * time.Second
)

// heldLookup is a domain waiting to be asked about again.
type heldLookup struct {
	event *et.Event
	name  string
	key   string
	after string    // the position to continue from
	since time.Time // start of the TTL period
	err   error     // the last refusal
}

// certSpotterHeld has the held lookups of each session.
type certSpotterHeld struct {
	mu       sync.Mutex
	sessions map[et.Session]*heldSession
	// overrides of the constants above, for tests
	maxWait, minWait time.Duration
}

type heldSession struct {
	lookups []*heldLookup
	waited  time.Duration
	running bool
}

// waitTime returns how long to wait before the next request, 0 when requests
// are allowed now.
func (cs *certSpotter) waitTime() time.Duration {
	cs.mu.Lock()
	wait := time.Until(cs.retryNotBefore)
	cs.mu.Unlock()

	if wait <= 0 {
		return 0
	}
	minWait := certSpotterMinWait
	if cs.held.minWait > 0 {
		minWait = cs.held.minWait
	}
	return max(wait, minWait)
}

func (cs *certSpotter) maxWait() time.Duration {
	if cs.held.maxWait > 0 {
		return cs.held.maxWait
	}
	return certSpotterMaxWait
}

// hold keeps a refused lookup for a retry in this session. It returns false
// when there is nothing to wait for (the refusal gave no Retry-After time) or
// the wait would exceed what the session has left.
func (cs *certSpotter) hold(l *heldLookup) bool {
	sess := l.event.Session
	wait := cs.waitTime()

	cs.held.mu.Lock()
	defer cs.held.mu.Unlock()

	hs := cs.held.sessions[sess]
	if hs == nil {
		hs = &heldSession{}
	}
	if !hs.running && (wait == 0 || hs.waited+wait > cs.maxWait()) {
		return false
	}
	if cs.held.sessions == nil {
		cs.held.sessions = make(map[et.Session]*heldSession)
	}
	if _, found := cs.held.sessions[sess]; !found {
		cs.held.sessions[sess] = hs
		context.AfterFunc(sess.Ctx(), func() {
			cs.held.mu.Lock()
			defer cs.held.mu.Unlock()
			delete(cs.held.sessions, sess)
		})
	}

	sess.Stats().AddHeld(1)
	hs.lookups = append(hs.lookups, l)
	if !hs.running {
		hs.running = true
		cs.log.Info("refused by the API; holding domains for a retry",
			"target", l.name, "wait", wait.Round(time.Second).String())
		go cs.retryHeld(sess, hs)
	}
	return true
}

// retryHeld waits out the Retry-After time and asks about the held domains
// one by one, until none are left or the session's waiting time is used up.
func (cs *certSpotter) retryHeld(sess et.Session, hs *heldSession) {
	for {
		wait := cs.waitTime()

		cs.held.mu.Lock()
		stop := sess.Ctx().Err() != nil || hs.waited+wait > cs.maxWait()
		if stop || len(hs.lookups) == 0 {
			dropped := hs.lookups
			hs.lookups = nil
			hs.running = false
			cs.held.mu.Unlock()

			for _, l := range dropped {
				err := l.err
				if err == nil {
					err = errCertSpotterRefused
				}
				cs.logFailure(l.event, l.name, err)
			}
			sess.Stats().AddHeld(-len(dropped))
			return
		}
		if wait > 0 {
			hs.waited += wait
			cs.held.mu.Unlock()

			select {
			case <-sess.Ctx().Done():
			case <-time.After(wait):
			}
			continue
		}
		l := hs.lookups[0]
		hs.lookups = hs.lookups[1:]
		cs.held.mu.Unlock()

		if cs.retry(l) {
			sess.Stats().AddHeld(-1)
			continue
		}
		// refused again: it keeps its place in front
		cs.held.mu.Lock()
		hs.lookups = append([]*heldLookup{l}, hs.lookups...)
		cs.held.mu.Unlock()
	}
}

// retry reports whether the lookup is finished: answered, failed for another
// reason than a refusal, or refused without a Retry-After time.
func (cs *certSpotter) retry(l *heldLookup) bool {
	e := l.event
	// another session may have looked it up in the meantime
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, cs.source, l.since) {
		return true
	}

	after, err := cs.run(e, l.name, l.key, l.after)
	if err == nil {
		cs.log.Info("held domain answered after the wait", "target", l.name)
		return true
	}
	if errors.Is(err, errCertSpotterRefused) && cs.waitTime() > 0 {
		l.after, l.err = after, err
		return false
	}
	cs.logFailure(e, l.name, err)
	return true
}
