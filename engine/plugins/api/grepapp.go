// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/caffix/stringset"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/time/rate"
)

const (
	// grepAppURL is grep.app's official interface for programs: MCP over
	// HTTP, free and without a key. The website's own search address
	// (grep.app/api/search) answers programs with a browser check.
	grepAppURL             = "https://mcp.grep.app/"
	grepAppProtocolVersion = "2025-03-26"
	grepAppTimeout         = 30 * time.Second
	grepAppRateLimitWait   = time.Minute
	grepAppTimeoutWait     = 5 * time.Second
	// grepAppUserAgent says what is asking: this is an interface for
	// programs, so the plugin does not claim to be a browser.
	grepAppUserAgent = "OWASP-Amass/5 (+https://github.com/owasp-amass/amass)"
)

// The failures worth a second attempt.
var (
	errGrepAppRateLimited = errors.New("rate limited")
	errGrepAppTimedOut    = errors.New("timed out")
)

// grepApp finds email addresses at a scope domain in public GitHub code.
// Each domain takes one searchGitHub call, which returns at most 10 files
// and has no paging: the addresses are a sample, not a complete list.
type grepApp struct {
	name          string
	log           *slog.Logger
	rlimit        *rate.Limiter
	rateLimitWait time.Duration
	timeoutWait   time.Duration
	source        *et.Source

	mu          sync.Mutex
	pausedUntil time.Time
}

func NewGrepApp() et.Plugin {
	// The service refused the 4th search in about 4 seconds.
	limit := rate.Every(2 * time.Second)

	return &grepApp{
		name:          "Grep.App",
		rlimit:        rate.NewLimiter(limit, 1),
		rateLimitWait: grepAppRateLimitWait,
		timeoutWait:   grepAppTimeoutWait,
		source: &et.Source{
			Name:       "Grep.App",
			Confidence: 50,
		},
	}
}

func (g *grepApp) Name() string {
	return g.name
}

func (g *grepApp) Start(r et.Registry) error {
	g.log = r.Log().WithGroup("plugin").With("name", g.name)

	name := g.name + "-Handler"
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       g,
		Name:         name,
		Position:     24,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   []string{string(oam.Identifier)},
		EventType:    oam.FQDN,
		Callback:     g.check,
	}); err != nil {
		return err
	}

	g.log.Info("Plugin started")
	return nil
}

func (g *grepApp) Stop() {
	g.log.Info("Plugin stopped")
}

func (g *grepApp) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}

	if !support.HasSLDInScope(e) {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.Identifier), g.name)
	if err != nil {
		return err
	}

	var names []*dbt.Entity
	if !support.AssetMonitoredWithinTTL(e.Session, e.Entity, g.source, since) {
		names, err = g.query(e, fqdn.Name)
		if err == nil {
			support.MarkAssetMonitored(e.Session, e.Entity, g.source)
		} else if e.Session.Ctx().Err() == nil {
			support.LogLookupFailure(g.log, g.name, fqdn.Name, err.Error())
		}
	}

	if len(names) > 0 {
		g.process(e, names)
	}
	return nil
}

// query returns the stored email entities for the domain. An error means
// that Grep.App did not answer; check() marks the name monitored only when
// there is none. An answer without matches is not an error.
func (g *grepApp) query(e *et.Event, name string) ([]*dbt.Entity, error) {
	pattern := `[a-zA-Z0-9._-]+@` + regexp.QuoteMeta(name)
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}

	// At most one retry per lookup, whichever failure came first.
	texts, err := g.search(e, pattern)
	switch {
	case errors.Is(err, errGrepAppRateLimited):
		texts, err = g.search(e, pattern) // waits for the pause to end
	case errors.Is(err, errGrepAppTimedOut):
		if err := sleepContext(e.Session.Ctx(), g.timeoutWait); err != nil {
			return nil, err
		}
		texts, err = g.search(e, pattern)
	}
	if err != nil {
		return nil, err
	}

	emails := stringset.New()
	defer emails.Close()
	for _, text := range texts {
		emails.InsertMany(re.FindAllString(text, -1)...)
	}
	return g.store(e, emails.Slice()), nil
}

// search sends one searchGitHub call and returns the text of each result.
// A rate-limit answer pauses the searches of every handler instance.
func (g *grepApp) search(e *et.Event, pattern string) ([]string, error) {
	body, err := grepAppRequestBody(pattern)
	if err != nil {
		return nil, err
	}
	if err := g.wait(e.Session.Ctx()); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), grepAppTimeout)
	defer cancel()

	e.Session.NetSem().Acquire()
	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
		Method: http.MethodPost,
		URL:    grepAppURL,
		Header: amasshttp.Header{
			"Content-Type":         []string{"application/json"},
			"Accept":               []string{"application/json, text/event-stream"},
			"MCP-Protocol-Version": []string{grepAppProtocolVersion},
			"User-Agent":           []string{grepAppUserAgent},
		},
		Body: body,
	})
	e.Session.NetSem().Release()

	var texts []string
	if err == nil && resp != nil && resp.StatusCode == http.StatusTooManyRequests {
		err = fmt.Errorf("%w: HTTP %d", errGrepAppRateLimited, resp.StatusCode)
	} else if grepAppTimedOut(resp, err) {
		err = fmt.Errorf("%w: %s", errGrepAppTimedOut, support.HTTPLookupFailure(resp, err))
	} else if reason := support.HTTPLookupFailure(resp, err); reason != "" {
		err = errors.New(reason)
	} else {
		texts, err = parseGrepAppAnswer(resp.Body)
	}

	if errors.Is(err, errGrepAppRateLimited) {
		g.mu.Lock()
		g.pausedUntil = time.Now().Add(g.rateLimitWait)
		g.mu.Unlock()
	}
	return texts, err
}

// grepAppTimedOut reports whether a search ran out of time. Grep.App
// answers such a search with HTTP 504 after about 15 seconds, which is also
// when the session's client stops waiting for a reply, so either can come
// first.
func grepAppTimedOut(resp *amasshttp.Response, err error) bool {
	if err != nil {
		var ne net.Error
		return errors.As(err, &ne) && ne.Timeout()
	}
	return resp != nil && resp.StatusCode == http.StatusGatewayTimeout
}

// wait blocks until a rate-limit pause is over and the limiter allows the
// next request.
func (g *grepApp) wait(ctx context.Context) error {
	g.mu.Lock()
	pause := time.Until(g.pausedUntil)
	g.mu.Unlock()

	if err := sleepContext(ctx, pause); err != nil {
		return err
	}
	return g.rlimit.Wait(ctx)
}

// sleepContext waits for d, or returns the context's error when it ends
// first.
func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func grepAppRequestBody(pattern string) (string, error) {
	type arguments struct {
		Query     string `json:"query"`
		UseRegexp bool   `json:"useRegexp"`
	}
	type params struct {
		Name      string    `json:"name"`
		Arguments arguments `json:"arguments"`
	}

	b, err := json.Marshal(struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Method  string `json:"method"`
		Params  params `json:"params"`
	}{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "tools/call",
		Params: params{
			Name:      "searchGitHub",
			Arguments: arguments{Query: pattern, UseRegexp: true},
		},
	})
	return string(b), err
}

type grepAppMessage struct {
	Result *struct {
		// Content is nil when the field is missing, which is not an answer.
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// parseGrepAppAnswer returns the text of each result in the body of an
// HTTP 200 response, which is an event stream or plain JSON. Grep.App
// reports failures, its rate limit included, with status 200 too; they are
// returned as errors.
func parseGrepAppAnswer(body string) ([]string, error) {
	for _, data := range grepAppMessages(body) {
		var msg grepAppMessage
		if err := json.Unmarshal([]byte(data), &msg); err != nil {
			return nil, fmt.Errorf("undecodable response: %w", err)
		}
		if msg.Error != nil {
			return nil, grepAppFailure(fmt.Sprintf("error %d: %s", msg.Error.Code, msg.Error.Message))
		}
		if msg.Result == nil {
			continue // a notification, not the reply
		}

		texts := make([]string, 0, len(msg.Result.Content))
		for _, c := range msg.Result.Content {
			texts = append(texts, c.Text)
		}
		if msg.Result.IsError {
			return nil, grepAppFailure("tool error: " + strings.Join(texts, " "))
		}
		if msg.Result.Content == nil {
			return nil, errors.New("result without content")
		}
		return texts, nil
	}
	return nil, errors.New("response without a result")
}

// grepAppFailure turns a failure's text into an error. The rate limit is
// recognized by "Too Many R", because the service can cut its text short.
func grepAppFailure(text string) error {
	const maxLen = 200

	limited := strings.Contains(text, "Too Many R")
	if len(text) > maxLen {
		text = strings.ToValidUTF8(text[:maxLen], "")
	}
	if limited {
		return fmt.Errorf("%w: %s", errGrepAppRateLimited, text)
	}
	return errors.New(text)
}

// grepAppMessages returns the JSON messages in a body: the body itself
// when it is plain JSON, or the data of each event of an event stream.
func grepAppMessages(body string) []string {
	body = strings.TrimSpace(body)
	if strings.HasPrefix(body, "{") {
		return []string{body}
	}

	var msgs, data []string
	flush := func() {
		if len(data) > 0 {
			msgs = append(msgs, strings.Join(data, "\n"))
			data = nil
		}
	}
	for line := range strings.SplitSeq(body, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			flush()
		} else if v, ok := strings.CutPrefix(line, "data:"); ok {
			data = append(data, strings.TrimPrefix(v, " "))
		}
	}
	flush()
	return msgs
}

func (g *grepApp) store(e *et.Event, emails []string) []*dbt.Entity {
	return support.StoreEmailsWithSource(e.Session, emails, g.source, g.name, g.name+"-Handler")
}

func (g *grepApp) process(e *et.Event, assets []*dbt.Entity) {
	support.ProcessEmailsWithSource(e, assets, g.source)
}
