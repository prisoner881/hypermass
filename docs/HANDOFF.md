# Hypermass — Project Handoff

What someone taking over Hypermass needs on day one: the current state,
where everything is, how to run and change it, what is in flight, and the
decisions already made. It is deliberately practical. **Why** each part of
Hypermass exists is in `docs/HYPERMASS_BRIEFING.md`; this document points
there instead of repeating it.

It assumes the reader has **no access to earlier chats or sessions**. An
AI assistant starting here should read sections 1, 2, 5, 6 and 7 before
anything else; section 10 is a checklist for taking over.

**Reading order**

1. This document (one sitting).
2. `docs/HYPERMASS_BRIEFING.md`: Part I for orientation, section 11 (the
   change-impact guide) before touching code, then the Part II section for
   whatever you are changing.
3. `docs/CHANGELOG.md` when you need the history of a change.
4. `docs/MAINTAINERS.md` for file-level detail and incident write-ups.

State as of **2026-12-31**, at release `hypermass-v1.2.8`. Things move
quickly here (six pull requests can land in an evening), so check the
branch head, tags and open pull requests against GitHub first.

---

## 1. Snapshot

| Item | State |
|---|---|
| Project | Hypermass, a fork of OWASP Amass v5 (upstream v5.1.1, `79299dce`) for authorized external attack-surface enumeration at FortifyData |
| Repository | `github.com/prisoner881/hypermass`, **public** |
| Active branch | `hypermass-1.2`, also GitHub's default branch; new work lands here by PR |
| Latest release | `hypermass-v1.2.8`, an annotated tag on the merge of PR #68, 2026-12-31: 1.2.7 plus the fix that keeps unrelated companies apart |
| Previous branch | `hypermass-1.1` at `f4e002e3` (PR #32), untouched since 2026-11-05 |
| Frozen branch | `service-detection` at `176be5e5`; never commit to it |
| Earlier releases | `hypermass-v1.2.7` and `v1.2.6` (12-31), `v1.2.5` (12-30), `v1.2.4` and `v1.2.3` (12-29), `v1.2.2` and `v1.2.1` (12-28), `v1.2.0` (12-03), all on `hypermass-1.2`; `hypermass-v1.0.0` (`5041be70`). 1.1 was never tagged; its changes are in 1.2. Only 1.0 and 1.2.0 have a GitHub release page; 1.2.1 to 1.2.8 are tags only |
| Open pull requests | none at the time of writing, apart from the one that carries this update |
| Build in use | the operator's `compose.yaml` builds `engine` and `enum` from the branch `#hypermass-1.2`, so each rebuild takes the newest merged code (pin `#hypermass-v1.2.8` to stay on the release). The operator wants `~/hypermass` and this build kept equal to the branch: update both after every merge, never during an enumeration |
| Toolchain | Go 1.26.12 in the `Dockerfile` and CI; `go.mod` says 1.26.0, which is only the minimum |
| Last verified runs | 41 live enumerations on the 1.2.4 code and 8 on the code just before PR #52, all ended with exit code 0 and without a panic (section 6). The session-end sweep's 90 s limit was still hit on 2 of 61 sweeps; fixed by PR #55 |

---

## 2. People

- **The operator** (GitHub `prisoner881`) owns the repository and makes
  every decision not delegated below. They expect findings backed by data
  and plain corrections of earlier mistakes.
- **Keith** drives engines directly through the engine API, as production
  does. Every feature must work for an API-only caller with nothing but
  the session config.
- **The assistant** develops *and* tests Hypermass in one AI session on
  the operator's PC (the operator's decision, 2026-12-29). It
  investigates, designs, builds, runs live enumerations, documents and
  delivers changes. sourcecache is the operator's caching proxy between the
  engine and its data sources; the same session tests it.

**How it worked before.** Up to 1.2.4 the work was split. A cloud session
wrote the code and could not reach the host, database or logs. The testing
session on the PC ran the enumerations, reviewed each pull request and
ordered its merge at an exact commit. Older text that says the assistant
"cannot reach the operator's host", or that a testing session "ordered" a
merge, describes that time.

**Who decides what** (the operator's rules of 2026-12-29)

| Step | Rule |
|---|---|
| Merging a PR into `hypermass-1.2` | The assistant, as it sees fit, **as long as tests show that the new code is effective and free of bugs** |
| Version tags (`hypermass-vX.Y.Z`) | The assistant may create and push them without asking |
| GitHub release page | Not covered by the rules above: ask first |
| Building a proposal or fixing a suspected defect (section 7) | The operator's go-ahead |
| Anything else that cannot be undone | The operator's OK |

One session now writes, tests and merges, so nobody else reviews the code.
The tests and the live runs are the only check: do not merge on "should
work".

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
Appendix C. 9.5 was corrected on 12-29 (PR #56): a pooler that uses
`track_extra_parameters` for the timeouts should be changed. Production
engines should set `AMASS_ENGINE_RESOLVERS` to their own, unfiltered
resolvers (briefing §8.1).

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
cd ~/amass-docker-compose
sudo docker compose build --no-cache engine enum
sudo docker compose up -d --force-recreate engine
```
`compose.yaml` builds from the `hypermass-1.2` branch, so a rebuild takes
whatever has been merged there, including changes made after the last
release. `--no-cache` matters: without it Docker may reuse a cached copy of the
branch. Confirm the build with the engine's start-up line:
```bash
cd ~/amass-docker-compose
L=$(sudo find logs/amass -name '*.log' -mmin -330)
sudo grep -hF 'engine build info' $L | tail -1 | grep -oE 'wappalyzergo=[^ ]*|vcs_revision=[^ ]*'
```
(wappalyzergo `v0.3.16` means a build of 1.2.4 or later, `v0.3.11` one of
1.2.0 to 1.2.3; `vcs_revision` is usually missing because Docker builds
from Git without `.git`.)

**If the engine runs behind a caching proxy** (`HTTPS_PROXY`), the proxy
must hold a crt.sh request for at least 2 minutes and allow 5 at once,
not hold a SiteDossier request longer than 2 minutes, and accept CONNECT to
port 43 for WHOIS and BGP.Tools (or list those servers in `NO_PROXY`).
There is no fallback to a direct connection. sourcecache meets all of these.

**Failed source lookups** are in the engine log as `lookup failed; not
marked, will retry next session`. At most one line per plugin per minute is
written, so the lines show *which* source fails, not how often;
`failures_since_last_log` has the count.

**Log hygiene:** logs go back months; always narrow the files with `find
-mmin -N` first, then filter lines by session ID (briefing §14.1).

---

## 5. Changing Hypermass (the workflow)

The full procedure is briefing §13; the short form:

1. Agree the change with the operator (evidence first). Fixes that a live
   run showed to be needed were usually wanted; proposals (section 7) need a
   go-ahead.
2. Branch from `origin/hypermass-1.2`. Write tests that **fail on the old
   code**, then pass. Run, with Go 1.26.12:
   ```bash
   export GOTOOLCHAIN=go1.26.12 CGO_ENABLED=0
   go vet ./... && go test ./...
   gofmt -l <changed files>
   ```
   With CGO off the whole repository builds; with it on,
   `internal/libpostal` needs the C library. Sweep and database changes
   also run against a scratch PostgreSQL (`HYPERMASS_TEST_POSTGRES_DSN`,
   briefing §15). Tests use canned answers, so say plainly in the PR what
   has not run against a live service or in an enumeration.
3. Update `MAINTAINERS.md`, the briefing and `CHANGELOG.md` in the same
   change.
4. One commit per change, author `Claude <noreply@anthropic.com>` when the
   assistant makes it, with the session's attribution trailers; no model
   names anywhere else.
5. Push the branch and open a PR **into `hypermass-1.2`**. Before merging,
   show that the change works and breaks nothing (section 2): the tests,
   for engine code also a live enumeration on a build of the branch, and a
   reread of the diff as a reviewer would. Merge with a merge commit, as for every PR so far,
   pinned to the tested commit (`gh api -X PUT
   repos/prisoner881/hypermass/pulls/N/merge -f merge_method=merge -f
   sha=<full hash>`). Then verify: the branch's tree equals the tested
   commit's tree, and `hypermass-1.1` and `service-detection` have not
   moved. Never push directly to `hypermass-1.1`, `hypermass-1.2` or
   `service-detection`.
6. Tell the operator whether a rebuild is needed (engine code: yes; `docs/`
   or `utility/`: no), and give the check for the next run.

**Releasing**

1. Merge the code PRs first and the changelog PR **last**: the tag goes on
   the changelog PR's merge commit, otherwise it leaves out part of the
   release.
2. Run at least two enumerations on the final code. A code change after
   that normally means running them again; it was waived for PR #52.
3. Tag that merge commit, by its full hash, then check on GitHub where the
   tag points, and tell the operator:
   ```bash
   cd ~/hypermass
   git fetch origin hypermass-1.2
   git tag -a hypermass-vX.Y.Z -m "Hypermass X.Y.Z" <full merge commit hash>
   git push origin refs/tags/hypermass-vX.Y.Z
   ```
   Pushing tags from the operator's PC works. Cloud sessions cannot: `git
   push` and the GitHub API both answered 403. Use the `hypermass-v`
   prefix: the repository inherits upstream's plain `v` tags. The `docker`
   and `goreleaser` workflows run only for tags that start with `v`, so a
   Hypermass tag publishes nothing.
4. A GitHub release page is optional and made by hand. Ask before
   publishing one.

**CI.** Only `lint` runs here (`go.yml` covers `main` and `develop`, which
Hypermass does not use), so **no workflow runs the tests**: run them
yourself. `lint` runs once per pull request, on Linux and Windows, over
the whole repository, with a fixed linter version (`lint.yml`). Since PR
#57 there are no old findings, so **a red run means something to fix**.
Raise the linter version in a pull request of its own: a new version can
bring new rules. It can also be started by hand ("Run workflow").

**Commands for the operator** start with the `cd` they need, use full
commit hashes, and come with what the output should show.

**On the operator's PC**
- The clone, the compose directory and the logs are where section 3.2 says.
  Check first what the session can really reach, the database included.
- Diagnostics stay **read-only** (briefing §12), even with direct access:
  the database is large and shared with running enumerations.
- Never rebuild or restart `engine` while an enumeration runs.
- Do not copy anything from the real `config/` files into the repository.
- `internal/libpostal` could not be built there with CGO on, because the C
  library is missing; `CGO_ENABLED=0` avoids it.

**In a cloud session** (if one is used again; details change)
- Reading the repository needs nothing (it is public). Pushing needs the
  repository attached with push access, cloned to `/home/user/hypermass`.
- GitHub API calls go through `gh api` (REST); `gh pr`/`gh issue` do not
  work. If it is not available, deliver a patch (`git format-patch`,
  verified with `git am` on a clean checkout of the base) with an apply
  block for the operator.
- Outbound hosts are allowlisted per environment. The operator can allow a
  host on request; `mcp.grep.app` and `dnshistory.org` were allowed for
  live checks.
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

**Shipped since 1.2.0** (all on `hypermass-1.2`; details in
`CHANGELOG.md`). "Live" says what is known from real services or
enumerations.

| PR | Release | What | Live |
|---|---|---|---|
| #68 | 1.2.8 | Organizations are matched by identity instead of alike names | Two enumerations on a branch build ended with exit code 0 and without a panic (9 and 13 minutes), with a dozen more running; the mixed organization that led to this got nothing more. A replay of 342 GLEIF records shows the difference: 53 mixed organizations on the old code, none on the new |
| #67 | 1.2.7 | ipverse: a lock for the list of filled ASes; two handlers writing it at once had ended an engine | Three enumerations on a branch build ended with exit code 0 and without a panic (11 to about 45 minutes, 127 to 569 FQDNs); the crash itself is shown by the test, which ends the old code with the same fatal error |
| #66 | 1.2.6 | SiteDossier: a session stops asking after 10 minutes or two lookups in a row without an answer | Two enumerations that had been almost idle after about 2.5 hours ended in 14 minutes each when started again, exit code 0, same number of FQDNs and addresses |
| #58–#63 | 1.2.5 | Many enumerations side by side: one backlog count per session, BGP.Tools without its 5 s wait, organizations stored side by side, rolled back writes sent again, a patient start, a deadline per DNS record | See "The 1.2.5 build" below |
| #52 | 1.2.4 | wappalyzergo v0.3.16. "Hostinger Horizons" is now "Hostinger AI Builder" and is stored as a new product | Two enumerations ended cleanly in 18 and 16 minutes, with 975 and 82 technology detections. Old and new versions were compared on sample pages by calling the library directly, **not** through the engine on the same site |
| #51 | 1.2.4 | `nyaruka/phonenumbers` v1.8.1 (GO-2026-7098) | In the enumerations below |
| #50 | 1.2.4 | Image and CI build with Go 1.26.12 (41 standard library findings cleared) | In the enumerations below |
| #49 | 1.2.4 | `golang.org/x/net` v0.65.0 (GO-2026-7051) | In the enumerations below |
| #47 | 1.2.4 | CertSpotter holds refused domains and retries them after `Retry-After`, waiting at most 15 minutes per session | One run with 8 scope domains, beside four others on the same key: one held domain was completed, the rest given up at the limit. 28 minutes, against 26 and 27 without it |
| #46 | 1.2.4 | WHOIS and BGP.Tools go through `HTTPS_PROXY` when it is set | 81 BGP.Tools and 14 WHOIS queries through the proxy in one run. `whois.nic.es` cannot be reached, with or without the proxy |
| #45 | 1.2.4 | Domain RDAP/WHOIS only for names one label below their ICANN suffix, so cloud hosts are skipped | In the enumerations below. Before it, one run spent about 80 minutes on such lookups |
| #44 | 1.2.3 | crt.sh waits 2 minutes in its own step; CertSpotter backs off only on HTTP 429 or 403 | 12 domains: 11 crt.sh answers (0 of 9 before) and 9 from CertSpotter before its quota ran out (1 of 9 before) |
| #43 | 1.2.2 | SiteDossier page addresses and pacing; DNSHistory failures unmarked; DNSRepo not loaded | 9 domains in about 21 minutes: SiteDossier found 6 new names, DNSHistory's redirect was logged as a failure, DNSRepo sent nothing |
| #42 | 1.2.1 | Grep.App uses its official interface; failures unmarked | Answers arrive in real runs and results are stored; it is rate-limited often |

The two enumerations that decided the 1.2.4 release ended cleanly after 28
minutes each. They ran on the code **before** PR #52; the operator saw no
need to repeat them.

**The 1.2.5 build** (2026-12-30, up to 31 enumerations side by side on one
database, all six changes in one image): the first six to end did so with
exit code 0; five of them were small scopes of 12 to 16 minutes. Full tests
and `go vet` are clean.
- #58: enumerations that had crawled at 35 to 80 items a minute did 231 to
  938. Short slow spells still occur while the database is busy.
- #59: 0.35 s per BGP.Tools answer, 5.3 s before.
- #60: the same organization is still stored more than once at times, about
  as often as before (1.24 against 1.28 per organization). That is an older
  fault, not looked into yet.
- #61: PostgreSQL counted about 100 deadlocks in one evening, and none of the
  2.7 million log lines of 50 sessions reports one. That the write is sent
  again is shown by the tests, not by a log line: a retry is silent.
- #62: none of about 40 starts failed.
- #63: no record was dropped for want of time.

**The runs on the finished 1.2.4 code** (night of 2026-12-28/29, up to
seven engines side by side, all sources through sourcecache): 41
enumerations, 39 of them on a build of the tag and 2 on the same code just
before it was tagged. All ended with exit code 0, and no engine log has a
panic. They took 11 minutes to 8.9 hours, 37 minutes in the middle;
three took more than 3 hours. Why the longest one took 8.9 hours has not
been looked into.

**The session-end sweep.** PR #37 (11-26) had raised its query limit from
60 to 90 s per chunk of 5,000 IPs. Of the 61 sweeps logged that night, 2
still passed it and walked their IPs one at a time, for 33 and 81 minutes.
The cause: the query read every name on each shared-hosting address, and
other companies' names are rarely in the database's cache. PR #55 asks from
the scope's own names instead (MAINTAINERS 13.12).

Live on a branch build (12-29), two of them the scopes that had failed:

| Done IPs | Query | Walked | Whole run | Same scope on 1.2.4 |
|---|---|---|---|---|
| 14,325 | 1 s | 0 | 128 minutes | 211 minutes |
| 8,180 | 0.8 s | 0 | 36 minutes | 97 minutes |

Six more, run at the same time (519 to 2,705 Done IPs), took 1 s or less
per query and walked nothing. All eight ended with exit code 0.

An earlier version of this document said that the walk loses no IP. That was
not certain: an IP whose names could not be read within 5 s was skipped
without a log line. PR #55 counts and logs them.

To check a run (the engine writes the line at session end):
```bash
cd ~/amass-docker-compose
L=$(sudo find logs/amass -name '*.log' -mmin -330)
sudo grep -hF 'miss-list query' $L | cut -c1-420 | tail -3
```
`from_scope_names` should be `true`, `failed_chunks` and `walk_ips` 0, and the dashboard's end-work
row should read `requeue (batch)`. Engines started outside the Compose
file log as JSON to `logs/amass/catch_all/<container>.amass-net/`, where
the fields look like `"failed_chunks":0`.

---

## 7. Open work

### 7.1 Proposed, not built (each awaits the operator's go-ahead)

1. *Done in PR #55:* the walk checks the cheap filters first.
2. *Dropped:* splitting a timed-out chunk. With PR #55 chunks are only the
   fallback.
3. *Not needed:* narrowing each chunk by its tag filters first. The query
   plan showed that PostgreSQL already does this.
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
   2026-02-06, and `golang.org/x/net`, the module it comes from, had not
   refreshed it by the end of 2026, so updating that module does not help.
   Not urgent. Preferred approach: take the list from publicsuffix.org, at
   build time or refreshed at run time with the compiled-in copy as
   fallback, not a copy maintained by hand.
8. **Module updates for known advisories**, for the next version:
   govulncheck v1.11.0 (database of 2026-12-16) also lists these as
   called. From reading the code, scanned sites and data sources cannot
   reach any of them, so they are not urgent:

   | Module | Now | Fixed in | Advisories |
   |---|---|---|---|
   | `github.com/gobwas/ws` | v1.4.0 | v1.5.0 | GO-2026-6940 |
   | `github.com/jackc/pgx/v5` | v5.9.1 | v5.9.2 | GO-2026-5004 |
   | `github.com/klauspost/compress` | v1.18.5 | v1.20.2 | GO-2026-6865 |
   | `google.golang.org/grpc` | v1.80.0 | v1.83.1 | GO-2026-6061, GO-2026-6348 |
   | `github.com/go-openapi/swag/yamlutils` | v0.25.5 | v0.27.1 | GO-2026-7138 |

   All are indirect. The test used to sort them: can data from a scanned
   site, or a source's answer, reach the vulnerable code? Run govulncheck
   again first; new advisories may have appeared.
9. *Done in PR #57:* the lint findings. There were 43, not the 31
   reported: the linter hid repeats of the same message.

**Known limits of 1.2.5** (accepted for now, no work agreed):
- **CertSpotter's quota.** The key allows about 10 requests an hour and is
  shared by every simultaneous enumeration, while a domain with any
  certificates needs at least 2. Retrying cannot raise that, so some
  domains stay unmarked for later runs.
- **crt.sh beyond 2 minutes.** Behind the caching proxy, crt.sh's database
  can fail slowly before its website is tried, and the total can pass 120
  seconds. Hypermass then gives up, and nothing asks again **in the same
  run**: finished names stay in the session's backlog. The proxy keeps late
  answers for about 3 days, so the next run can still get them.
- **Several engines behind one IP address** each keep to crt.sh's limit
  without knowing of each other.
- **`example.uk.com` and similar** names under privately sold suffixes get
  no registry lookup (see section 8).
- **Grep.App** retries a lookup once in all, whatever failed. A separate
  retry for time-outs and for rate limits would recover more domains, at up
  to about a minute more per lookup.
- **Tech-Stack has no test of its own**; a wappalyzergo update is checked
  only by comparing the library's output.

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
- **The next release** (`hypermass-v1.2.8` or `v1.3.0`): nothing is
  scheduled. The module updates in 7.1 are still waiting for one. Follow
  "Releasing" in section 5.

- **A rarer engine crash, seen once (12-30), not fixed:** `panic: send on closed
  channel` in the DNS library (`owasp-amass/resolve` v0.10.0,
  `types/request.go`). An engine that dies leaves its `enum` client waiting.

### 7.4 Work outside `hypermass-1.2`

- **Branches on GitHub:** delete a branch as soon as it is merged (operator,
  2026-12-30); the pull request and the tags keep the history. Ask before
  deleting one that was never merged. `hypermass-1.1` and
  `service-detection` stay.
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
| Changes go in by PR into `hypermass-1.2`; the assistant merges once tests prove the change, and tags versions | since 2026-12-29 (section 2) |
| Development and testing are done in one session on the operator's PC | since 2026-12-29; it ends the passing of messages between sessions |
| Static lists of exceptions: only where they are the best solution | the operator's refinement of the rule above. First look for characteristics the members share that Hypermass can obtain reliably. Existing lists stay |
| Registry lookups follow the ICANN suffix alone; no list of sold private suffixes, no CentralNic servers | built for PR #45 and taken out: a list to maintain, and proper support is a separate feature |
| An RDAP 404 still falls back to port-43 WHOIS | dropping it was considered for PR #45; some registries' RDAP servers answer 404 wrongly |
| The other `EffectiveTLDPlusOne` uses keep the private suffixes | otherwise a certificate for `x.cloudfront.net` could put `cloudfront.net` in scope |
| crt.sh: 120 s, own pipeline step, one request per 12 s, at most 5 at once | chosen by the operator over 15 s, 60 s, and 120 s in the shared step, which could add hours for 100 or more domains. The cap answers their concern about overlapping calls |
| CertSpotter: hold and retry, at most 15 minutes per session | chosen over reordering domains; no pipeline slot is held while waiting |
| WHOIS and BGP.Tools never fall back to a direct connection when `HTTPS_PROXY` is set | a failing proxy must be visible |
| Grep.App: official interface, one retry, a program User-Agent | do not work around the website's browser check |
| DNSRepo not loaded; DNSHistory stays loaded | DNSRepo's successor is paid-only and bars bots; DNSHistory may return |
| Security notes in public text name the advisory and the update, never how to trigger it | the repository is public |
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
| Database tuning | `docs/hypermass_tuning.sql`: every change to asset-db's functions and indexes goes in here, in the same commit |
| Compare a branch | `https://github.com/prisoner881/hypermass/compare/hypermass-1.2...<branch>?expand=1` |

---

## 10. Taking over: checklist

1. Fetch the repository and compare section 1 with GitHub: branch head,
   tags, open pull requests.
   ```bash
   cd ~/hypermass
   git fetch origin --tags
   git log --oneline hypermass-v1.2.5..origin/hypermass-1.2
   ```
2. Read briefing Part I, §11, §12 and §16, and the section for whatever you
   will change. Someone who knows Hypermass only from its runs most needs
   the pipeline (briefing §2 and Appendix A), the lookup rule (§6.1), scope
   (§7) and the asset-db facts (§9.1).
3. Run the full tests once on an unchanged checkout (section 5), so that a
   later failure can be told from an old one.
4. Fill any gap this document leaves. One is known: old and new
   wappalyzergo have not been compared on the same site through the engine.
5. Ask the operator what comes next. Nothing is in progress. The deferred
   work is 7.1 items 8 and 9 (small, already meant for the next version).
   The other contained candidates, from 7.2, are the banner pre-peek and
   enum's endless wait.
6. Update this document in the same change as your work, so that the next
   reader can rely on it.
