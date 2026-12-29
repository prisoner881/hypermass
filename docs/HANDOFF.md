# Hypermass — Project Handoff

What someone taking over Hypermass needs on day one: the current state,
where everything is, how to run and change it, what is in flight, and the
decisions already made. It is deliberately practical. **Why** each part of
Hypermass exists is in `docs/HYPERMASS_BRIEFING.md`; this document points
there instead of repeating it.

**Reading order for a new developer**

1. This document (one sitting).
2. `docs/HYPERMASS_BRIEFING.md`: Part I for orientation, section 11 (the
   change-impact guide) before touching code, then the Part II section for
   whatever you are changing.
3. `docs/CHANGELOG.md` when you need the history of a change.
4. `docs/MAINTAINERS.md` for file-level detail and incident write-ups.

State as of **2026-12-29**: release `hypermass-v1.2.4` on `hypermass-1.2`.

---

## 1. Snapshot

| Item | State |
|---|---|
| Project | Hypermass, a fork of OWASP Amass v5 (upstream v5.1.1, `79299dce`) for authorized external attack-surface enumeration at FortifyData |
| Repository | `github.com/prisoner881/hypermass`, **public** |
| Active branch | `hypermass-1.2`; new work lands here by PR. Its latest release is `hypermass-v1.2.4` (the merge of PR #48) |
| Previous branch | `hypermass-1.1` at `f4e002e3` (PR #32), untouched since 2026-11-05 |
| Frozen branch | `service-detection` at `176be5e5`; never commit to it |
| GitHub default branch | `hypermass-1.2` (set 2026-12-03) |
| Releases | `hypermass-v1.2.4` (Hypermass 1.2.4, 2026-12-29, on `hypermass-1.2`); `hypermass-v1.2.3` (Hypermass 1.2.3, 2026-12-29, on `hypermass-1.2`); `hypermass-v1.2.2` (Hypermass 1.2.2, 2026-12-28, on `hypermass-1.2`); `hypermass-v1.2.1` (Hypermass 1.2.1, 2026-12-28, on `hypermass-1.2`); `hypermass-v1.2.0` (Hypermass 1.2, 2026-12-03, on `hypermass-1.2`); `hypermass-v1.0.0` (`5041be70`). 1.1 was never tagged; its changes are in 1.2 |
| Open pull requests | none |
| Build in use | the operator's `compose.yaml` builds `engine` and `enum` from the branch `#hypermass-1.2`, so each rebuild takes the newest merged code (pin `#hypermass-v1.2.4` to stay on the release) |
| Last verified run | session `855e8c69…` (2026-11-26) on the 1.2 build before PR #37; see section 6 |

---

## 2. People

- **The operator** (GitHub `prisoner881`) owns the repository, runs every
  enumeration, and makes every decision. Expect findings backed by data and
  plain corrections of earlier mistakes.
- **Keith** drives engines directly through the engine API, as production
  does. Every feature must work for an API-only caller with nothing but
  the session config.
- **The assistant** (if one continues the work) investigates, designs,
  builds, tests, documents and delivers changes, and cannot reach the
  operator's host, database or logs: everything about a run comes from
  output the operator pastes.

---

## 3. Where everything is

### 3.1 Repository layout (fork-specific parts)

| Path | What |
|---|---|
| `engine/plugins/support/` | Shared helpers: port scan, ownership, scope decisions, DNS caps, lookup rule, active egress |
| `engine/plugins/service_discovery/` | Port-Prefilter, HTTP-Probes, Protocol-Probes (and the session-end sweep) |
| `engine/plugins/api/`, `scrape/`, `whois/` | Data sources, RDAP, WHOIS, BGP.Tools, GLEIF |
| `engine/plugins/horizontals/`, `engine/sessions/scope/` | Scope expansion |
| `engine/sessions/write_guard.go` | Database write guard |
| `engine/registry/osint_bypass.go` | FQDN OSINT bypass gate |
| `internal/net/active_egress.go` | Proxy dialers |
| `docs/` | This document, the briefing, changelog, MAINTAINERS, engine API reference, proxy guide, reporting SQL |
| `utility/` | The operator's scripts and config (credentials replaced by `CHANGE_ME`) |

### 3.2 The operator's host

| Item | Where |
|---|---|
| Clone | `~/hypermass` |
| Compose directory | `~/amass-docker-compose`: `compose.yaml`, `config/` (the real `config.yaml` and `datasources.yaml`), `data/`, `logs/`, `report/`, and the working copies of the scripts |
| Services | `engine`, `enum` (built from GitHub), `postal` (libpostal), `syslog`. No database container: the engine uses the standalone server below |
| Database | PostgreSQL at `192.168.1.125:5432`, database `assetdb` (asset-db schema plus `public.companies`, `public.domains`, `public.public_suffix_list` and the reporting functions) |
| SQL client | pgAdmin 4 on a Windows workstation |
| Engine | `nofile` raised to 8192 in `compose.yaml` (required; briefing §4.1) |

### 3.3 Credentials

The real database password and API keys live **only** in the operator's
files on the host (`config/config.yaml`, `config/datasources.yaml`,
`enum-companies.py`, `update-domains.py`). The repository is public: every
copy in `utility/` has `CHANGE_ME` in their place, and that must stay so.
Never put credentials in commits, PRs, docs or messages. The database host
address is not sensitive.

### 3.4 Production

30–50 engines on AWS EKS, one session each, against a shared PostgreSQL 17
behind pgBouncer (transaction pooling), driven by an orchestrator through
the engine API. Requirements are in MAINTAINERS 9.5 (pgBouncer) and
Appendix C. Production engines should set `AMASS_ENGINE_RESOLVERS` to
their own, unfiltered resolvers (briefing §8.1).

---

## 4. Running Hypermass (the operator's routine)

All from `~/amass-docker-compose` unless shown.

**Enumerate companies**
```bash
sudo python3 ./enum-companies.py                 # next company by schedule, forever
sudo python3 ./enum-companies.py 28656,411       # these first, in order
python3 ./enum-companies.py --report-only 28656  # report only, no enumeration
```
It picks never-enumerated companies first (by `run_schedule`), then the
oldest `last_enum`; NEVER/NULL schedules only when named. It restarts the
engine for each company, writes `./report/<id>-<name>.xlsx`, and stops the
queue on any `oam_enum` error. Ctrl-C writes a partial report; Ctrl-C again
abandons it. Currently runs `-active -active-strict=false` (no proxy on
the development host).

**Other tools**
```bash
python3 ./report-enumerated.py [--skip-existing]  # rewrite every enumerated company's report
python3 ./update-domains.py companies.csv          # sync companies/domains from the CSV (asks to confirm)
sudo python3 ./dashboard.py                        # live view of the running session
```

**Rebuild after an engine change** (when no enumeration is running):
```bash
sudo docker compose build --no-cache engine enum
sudo docker compose up -d --force-recreate engine
```
`compose.yaml` builds from the `hypermass-1.2` branch, so a rebuild takes
whatever has been merged there, including changes made after the last
release. `--no-cache` matters: without it Docker may reuse a cached copy of the
branch. Confirm the build with the engine's start-up line:
```bash
L=$(sudo find logs/amass -name '*.log' -mmin -330)
sudo grep -hF 'engine build info' $L | tail -1 | grep -oE 'wappalyzergo=[^ ]*|vcs_revision=[^ ]*'
```
(wappalyzergo `v0.3.16` means a build of 1.2.4 or later, `v0.3.11` one of
1.2.0 to 1.2.3; `vcs_revision` is usually missing because Docker builds
from Git without `.git`.)

**Log hygiene:** logs go back months; always narrow the files with `find
-mmin -N` first, then filter lines by session ID (briefing §14.1).

---

## 5. Changing Hypermass (the workflow)

The full procedure is briefing §13; the short form:

1. Agree the change with the operator (evidence first).
2. Branch from `origin/hypermass-1.2`. Write tests that **fail on the old
   code**, then pass. Run `go build ./engine/... ./config/...`, `go vet`
   and `gofmt -l` on changed packages, and `go test ./engine/... ./config/...
   ./internal/net/`. Sweep and database changes also run against a scratch
   PostgreSQL (`HYPERMASS_TEST_POSTGRES_DSN`, briefing §15).
3. Update `MAINTAINERS.md`, the briefing and `CHANGELOG.md` in the same
   change.
4. One commit per change, author `Claude <noreply@anthropic.com>` when the
   assistant makes it, with the session's attribution trailers; no model
   names anywhere else.
5. Push the branch, open a PR **into `hypermass-1.2`**, merge with a merge
   commit (every PR so far), then verify: the branch's tree equals the
   tested commit's tree, `hypermass-1.1` and `service-detection` have not
   moved. Never push directly to `hypermass-1.1`, `hypermass-1.2` or
   `service-detection`.
6. Tell the operator whether a rebuild is needed (engine code: yes; `docs/`
   or `utility/`: no), and give the check for the next run.

**Assistant access notes** (these change between sessions):
- Reading the repository needs nothing (it is public). Pushing needs the
  repository attached with push access, cloned to `/home/user/hypermass`.
- GitHub API calls go through `gh api` (REST); `gh pr`/`gh issue` do not
  work. The older GitHub MCP tools have been retired. If neither is
  available, deliver a patch (`git format-patch`, verified with `git am`
  on a clean checkout of the base) with an apply block for the operator.
- The sandbox has outbound HTTPS only (no DNS port, no WHOIS port 43, no
  access to the operator's network). PostgreSQL 16 binaries are installed
  for scratch test databases: run `initdb`/`pg_ctl` as the `postgres` user
  in a directory under `/tmp` that user can reach, listening on TCP
  (`-c listen_addresses=127.0.0.1 -c unix_socket_directories=''`), because
  the scratchpad path is too long for a Unix socket and not reachable by
  `postgres`. Remove the cluster afterwards.
- A single-branch clone does not track other branches: fetch them with an
  explicit refspec (`+refs/heads/X:refs/remotes/origin/X`), or tools will
  report false "unpushed" or "missing" branches.

---

## 6. Recent work and what is waiting to be verified

**Recently shipped** (all on `hypermass-1.2`):

| PR | Date | What |
|---|---|---|
| #33 | 11-24 | Session-end sweep's batched query restored (dead since PR #26 because `Session.DB()` became the write guard); failed chunks walk only their own IPs; wappalyzergo 0.3.11 |
| #34 | 11-24 | `utility/dashboard.py` with a per-phase end-work row |
| #35 | 11-24 | Operator scripts and config in `utility/`, credentials removed |
| #36 | 11-24 | Briefing rewritten (equal weight per area, change-impact guide); changelog created |
| #52 | 12-29 | Hypermass 1.2.4: wappalyzergo v0.3.16; "Hostinger Horizons" is now "Hostinger AI Builder". Compared on sample pages by calling the library directly |
| #51 | 12-29 | Hypermass 1.2.4: `nyaruka/phonenumbers` v1.8.1, which fixes GO-2026-7098 |
| #50 | 12-29 | Hypermass 1.2.4: the image and CI build with Go 1.26.12, for the standard library's security fixes |
| #49 | 12-29 | Hypermass 1.2.4: `golang.org/x/net` v0.65.0, which fixes GO-2026-7051 |
| #47 | 12-29 | Hypermass 1.2.4: CertSpotter holds refused domains and retries them after `Retry-After`, waiting at most 15 minutes per session. In a trial enumeration one held domain was completed and the rest were given up at the limit, because other runs shared the key's quota |
| #46 | 12-29 | Hypermass 1.2.4: WHOIS and BGP.Tools go through `HTTPS_PROXY` when it is set. Both were answered through a caching proxy in a trial enumeration; one WHOIS server (whois.nic.es) could not be reached, with or without the proxy |
| #45 | 12-29 | Hypermass 1.2.4: domain RDAP/WHOIS looks up only names one label below their ICANN suffix, so cloud hosts are skipped |
| #44 | 12-29 | Hypermass 1.2.3: crt.sh waits 2 minutes in its own step (one request per 12 s, at most 5 at once); CertSpotter backs off only on HTTP 429 or 403. Tested on canned answers, not yet in an enumeration. A caching proxy in front of the engine must hold crt.sh requests for at least 2 minutes and allow 5 at once |
| #43 | 12-28 | Hypermass 1.2.2: SiteDossier page addresses and pacing, DNSHistory failures unmarked, DNSRepo not loaded. Tested on canned answers, not yet in an enumeration |
| #42 | 12-28 | Hypermass 1.2.1: Grep.App moved to its official interface; failures unmarked. Checked against the live service, not yet in an enumeration |
| #37 | 11-26 | Sweep query: 90 s statement timeout per chunk (`SET LOCAL` in a read-only transaction), `slowest_chunk` logged |

**What the last run showed** (session `855e8c69…`, 1.2 build before
#37): the batch ran over 29,054 Done IPs in 6 chunks, 5 succeeded (25
misses requeued at once), chunk 4 hit asset-db's 60 s statement timeout,
and its 5,000 IPs went to the slow one-at-a-time walk. PR #37 is the fix
the operator chose (90 s; the Go deadline stays 90 s).

**To verify on the next large run** after rebuilding with PR #37:
```bash
L=$(sudo find logs/amass -name '*.log' -mmin -330)
sudo grep -hF 'miss-list query' $L | cut -c1-400 | tail -3
```
- `batch miss-list query … failed_chunks=0 walk_ips=0 slowest_chunk=…`:
  fixed; `slowest_chunk` shows the margin left under 90 s.
- `miss-list query failed for a chunk … after=… error=…`: still too slow;
  consider the proposals in section 7.1 (walk order, chunk splitting) or
  a smaller `missListChunk`.
- The dashboard's end-work row should read `requeue (batch)`.

---

## 7. Open work

### 7.1 Proposed, not built (each awaits the operator's go-ahead)

1. **Walk cheap filters first.** The one-at-a-time walk checks "does a
   seed name resolve to this IP" (loads every name pointing at it) before
   the cheap checks (fresh open ports, Protocol-Probes mark). Reordering
   would rule out most walked IPs with one indexed lookup. Small, safe.
2. **Split a timed-out chunk and retry halves** down to ~300 IPs, so only
   the slice holding expensive IPs is walked.
3. **Narrow each chunk by its tag filters first** in the SQL, then run
   the DNS-name check only on the survivors (PostgreSQL probably already
   does this; not guaranteed).
4. **Correct MAINTAINERS** where it disagrees with the code (listed in
   briefing §17).
5. **Audit the built-in resolver list**: several are filtering resolvers
   (answers for blocked names are sinkholes or NXDOMAIN), some are
   probably dead (Freenom). The proposal was one command for the operator
   to test each resolver from the host, then a cleaned list. NextDNS was
   judged unsuitable (profile-based, quota-limited).
6. **Reporting SQL performance**: `fqdn_by_domains` is `PARALLEL UNSAFE`
   and matches with `LIKE`; check with `EXPLAIN` whether it reads the
   whole `fqdn` table per call, and if so rewrite it to the range form
   `ips_by_domains` uses.
7. **A fresher Public Suffix List**: the compiled-in copy is from
   2026-02-06, and the module it comes from had not refreshed it by the end
   of 2026. Not urgent. Preferred approach: take the list from
   publicsuffix.org, at build time or refreshed at run time with the
   compiled-in copy as fallback, not a copy maintained by hand.
8. **Module updates for known advisories**, for the next version:
   govulncheck v1.11.0 (database of 2026-12-16) also lists these as
   called. From reading the code, scanned sites and data sources cannot
   reach any of them, so they are not urgent:
   - `github.com/gobwas/ws` v1.5.0 (GO-2026-6940)
   - `github.com/jackc/pgx/v5` v5.9.2 (GO-2026-5004)
   - `github.com/klauspost/compress` v1.20.2 (GO-2026-6865)
   - `google.golang.org/grpc` v1.83.1 (GO-2026-6061, GO-2026-6348)
   - `github.com/go-openapi/swag/yamlutils` v0.27.1 (GO-2026-7138)
9. **Lint findings**, for a later version: the `lint` workflow reports 31
   when it checks the whole repository, 25 unchecked errors and 6 style
   suggestions. Most are in tests, 15 of them in
   `internal/net/active_egress_test.go`. The others are in
   `engine/plugins/dns/` (`cname.go`, `ip.go`, `txt.go`), `pagelinks.go`
   and `certharvest.go`. A push of a new branch checks everything and so
   fails; the run for a pull request checks only new findings.

### 7.2 Suspected defects (from reading the code; unconfirmed)

Briefing §17 has the list: HTTP-Probes' dead banner pre-peek; a proxy
outage pruning stored ports; unbounded SOCKS5 CONNECT waits;
process-lifetime dedups (owned fill, IP-THC, CommonCrawl); `ForgetSession`
only on the end-work path; enum waiting forever if the engine dies during
end-work; RDAP re-querying answers that store nothing. Ask before fixing.

### 7.3 Larger planned work

- **Scope Phases 2–4** (vendor delegation, reverse-DNS operators, the seed
  fingerprint, distance limits, fan-in checks, a circuit breaker):
  briefing §7.11 and Appendix D. Ask whether each phase ships enforcing or
  observing.
- **Seed name match** (a registrant named like a seed domain counts as
  owner; would fix Mailchimp's networks being read as foreign): **on
  hold** by the operator; raise it with Phase 3.
- **The next release** (`hypermass-v1.2.5` or `v1.3.0`) when the operator
  decides: annotated tag on the branch head, a GitHub release with notes
  since the previous tag, grouped by area with PR numbers and upgrade
  notes (MAINTAINERS Part 12).

### 7.4 Work that exists outside the repository

- `oos-domain-counts.py`: counts, across WEEKLY and MONTHLY companies,
  how many companies link to each out-of-scope domain
  (`other_domains_by_inscope_domains`), 20 companies at a time, top 100 to
  CSV. Delivered to the operator; not in `utility/` (add it on request,
  with credentials kept out).
- Unmerged branches from an earlier assistant clone, not on GitHub:
  `feat/resolver-per-ns-ceiling` (raises the resolve library's
  per-nameserver rate ceiling for override lists), `feature/source-check`
  (`oam_sourcecheck`, a probe of every configured data source), and the
  shelved provider-ASN list (rejected by policy). Rebuild them if wanted.

---

## 8. Decisions on record

Standing decisions, so they are not re-litigated. The full policy list is
briefing §12.

| Decision | Context |
|---|---|
| asset-db stays unmodified: no fork, patch or upstream PR | work around it in Hypermass (write guard, `SET LOCAL`) |
| Nothing in the database is deleted or "cleaned up" | all data is valuable; development data is not repaired |
| No static lists of companies or providers | derive signals from data; vocabularies of words are fine |
| Owned-netblock fills stay full (no cap below /16) | thoroughness first |
| `scope_vetoes` ships as `enforce` | chosen for Phase 1; ask for each later phase |
| Seed name match on hold | revisit in Phase 3 |
| DNS and passive sources never use the active proxy | policy |
| No mid-run kill on proxy failure | an external monitor stops engines; start-up check only |
| All seeds are equally authoritative; `is_root` only orders domains | no root flag in scope logic |
| Credentials in `utility/` are `CHANGE_ME` placeholders, no code changes | the repository is public |
| The database host address and the `report-enumerated.py` docstring are fine as they are | not sensitive / not worth changing |
| Sweep query timeout 90 s, Go deadline unchanged | chosen over 120 s |
| Dashboard: no explanatory text under `requeue (walk)` | the label is enough |
| Changes go in by PR into `hypermass-1.2`, merged by the assistant when asked | since 1.2 |
| Diagnostics: commands, not scripts; read-only; efficient SQL; recent log files only | the database and logs are large and shared |

---

## 9. Quick reference

| Need | Where |
|---|---|
| Why a feature exists, what changing it affects | briefing Part II and §11 |
| Every change by date and PR | `docs/CHANGELOG.md` |
| Policies | briefing §12 |
| Log analysis, SQL rules, pprof | briefing §14 |
| Tests and fakes, scratch PostgreSQL | briefing §15 |
| Pipeline positions, constants, incidents | briefing Appendices A–C |
| Scope design for Phases 2–4 | briefing Appendix D |
| Engine API | `docs/engine_api.md` |
| Proxy setup | `docs/active_proxy_egress.md` |
| Reporting SQL | `docs/hypermass_functions.sql` (briefing §10.8) |
| Compare a branch | `https://github.com/prisoner881/hypermass/compare/hypermass-1.2...<branch>?expand=1` |
