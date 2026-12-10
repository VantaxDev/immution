# Live terminal dashboard (experimental, Python 3.9+)

Read-only gate-event viewer with opt-in traffic estimates, separate from the
engine, installer and unchanged
offline terminal.py prototype. Standard library only: curses, zoneinfo and
system Europe/Rome timezone data. No packages, endpoints or services added.
Run from this checkout: **live.py, presentation.py, cockpit.py, timeframes.py and traffic.py
must stay together** (copying only live.py from an older installation is not enough).

```sh
python3 experimental/dashboard/live.py --log /path/to/events.csv
python3 experimental/dashboard/live.py --log /path/to/events.csv --timeframe previous-week
python3 experimental/dashboard/live.py --log /path/to/events.csv --timeframe last7 --top 5
```

Without --log, reads /var/log/immution/events.csv and
/var/log/immution/prioris/events.csv. Repeat --log for independent sources,
not duplicate aliases of the same file. Source numbers are file provenance,
not verified sites. Use an account permitted to read the logs.

## One screen, not a scrollable report

Target **80x24** (79 printable columns to avoid terminal wrap). Metrics, range,
top claimed Hosts, Other, warnings, coverage and controls fit one viewport.
There is no scrolling offset: j/k, up/down and PageUp/Down do not scroll.
Help replaces the host area instead of appending a document. Resize recomputes
the layout. Small terminals show compact metrics/range and UNKNOWN coverage;
extreme sizes necessarily omit detail. Quit stays on the final row, even at
1x1. Use a dump for full text and unabbreviated names.

--top N sets a maximum of 1..20 (default 5), reduced further if the viewport
needs room for metrics. Ranking uses **blocked event records only**, descending,
with claimed hostname as deterministic tie-breaker. Monitor-only Hosts do not
enter the top. **Other includes every omitted Host**, including monitor-only
and rows hidden by height/top limit. Top + Other equals complete selected-scope
totals. IP unique counts overlap and must not be summed. A ~ marks a shortened
label, never a verified site identity or proof of a protected site.

Gate CSV unique-IP counts normalize IPv4-mapped IPv6 to its IPv4 address
before per-run salted hashing. Mixed spellings of that address across sources,
rotations or claimed Hosts count once within the selected scope and action;
blocked and monitor actions still have separate, overlapping unique counts.
Native IPv6, IPv4-compatible IPv6 and NAT64 addresses are not folded into IPv4.
All event totals remain unchanged; unique IPs are not counts of people or bots.
No raw address is retained in the cached events or exported.

- 1: today; 2: yesterday; 3: last7; 4: previous calendar week.
- t: cycle presets (from a custom range, return to today).
- Tab / n / p / left / right: claimed Host filter; 0: all Hosts.
- v: switch traffic / gate-event views (same site and period).
- r: bounded refresh; ?: help; q: quit.

--site example.org selects an untrusted claimed Host, not a trusted vhost.
IP/URL scope arguments are rejected; unknown selects rejected/non-domain claims.
Scope is explicit at 80x24; tiny views can abbreviate it. Default colors are
inherited from the terminal, including SSH light/dark themes. No palette
redefinition or forced background; curses restores terminal state.

## Traffic-first view

With at least one `--access-log SITE=PATH`, the interactive dashboard now opens
on **TRAFFICO**. Otherwise the existing gate-event view remains the default.
Use `v` to switch, or `--view traffic` / `--view gate` to choose the initial
screen. `--view` changes only interactive presentation; `--once`/`--export`
still contain the full sanitized report for both independent data sources.

```sh
python3 experimental/dashboard/live.py --log /path/to/events.csv \
  --access-log example.org=/path/to/example.org.access.log --timeframe last7
```

The primary KPI is **VISITE / STIMA BROWSER**, a conservative group count
compatible with browsing, **not verified humans, unique visitors or a calibrated
probability**. The heuristic is unchanged: see [DASHBOARD_VISITS.md](../../docs/DASHBOARD_VISITS.md).
Ambiguous groups, declared bot/tool UAs, scanner groups and internal groups
stay separate. HTTP requests are shown separately from session groups.

The screen summarizes the **selected period**, not only its latest observed
day, then shows a bounded daily table with relative browser-count bars and a
mapped-site comparison. It shows at most the last seven selected dates (fewer
at 80x24 to leave space for sites); omission is stated. `--once` lists all
observed site/dates. There is no interpolation: absent dates/sources are N/D;
zero browser groups is shown only when that scope has usable HTTP records.
Period/site totals sum observed groups; they do not deduplicate persons across
days or sites. Site labels come from operator log mappings, not request Host.
`n/p` visits mapped sites including sites with no gate events or no records.

Last-record age is measured **at the snapshot**. More than 15 minutes says
`non recente`, a display convention, not a service-health or logging-continuity
test (historical windows will naturally look old). Coverage is always UNKNOWN;
detected input problems add INCOMPLETE. Gate B/M counts remain a separate
untrusted claimed-Host scope. No blocked/visit percentage is calculated because
the gate and vhost log streams are not interchangeable.

### Safe local demonstration

No server access, packages or service changes are needed:

```sh
python3 experimental/dashboard/demo_traffic.py        # real curses, DEMO
python3 experimental/dashboard/demo_traffic.py --once # actual 80x24 rows
python3 experimental/dashboard/demo_traffic.py --preview /tmp/immution-demo-new
# Open /tmp/immution-demo-new/desktop.html (or stretto.html) locally.
```

Demo files use reserved names/addresses, a fixed 10 November 2026 snapshot,
temporary private fixture logs and no systemctl/network probes. All screens
and reports say DEMO. The optional HTML files are static pictures of actual
terminal renderer rows, not a new web application or live dashboard. Preview
directory must not already exist; files are private (0600, directory 0700).
Do not host production exports publicly.

### If the visits metric is absent

Merged source does not update an installed launcher. Check the **documented
installed dashboard revision** before assuming an aggregation bug; old copies
may predate traffic.py. This feature needs all four runtime modules together.
Even a current version cannot derive visits from gate events: selected-vhost
Combined logs must be explicitly mapped with `--access-log SITE=PATH`.
`--view traffic` explains an unmapped/empty selection with N/D. No automatic
Apache discovery, permissions change or production probe is performed.

## Calendar windows

All windows are **[inclusive start, exclusive end)** at local midnight in
**Europe/Rome**, not UTC dates or fixed 24-hour durations:

| Preset | Calendar window |
|---|---|
| today (default) | Today 00:00 to tomorrow 00:00 |
| yesterday | Yesterday 00:00 to today 00:00 |
| last7 | Six calendar dates before today through today; end tomorrow |
| previous-week | Previous Monday 00:00 to following Monday 00:00 (Mon-Sun) |

On Friday 2026-10-30, previous-week is
[2026-10-19T00:00:00+02:00, 2026-10-26T00:00:00+01:00), **169 hours**.
last7 instead starts 2026-10-24. DST days can be 23 or 25 hours; repeated hours
remain distinct by date and UTC offset internally. Event timestamps must be
timezone-aware; invalid/overflowing conversions are counted as malformed.

Custom ranges take dates, not ambiguous local clock times. Both options are
required, --end is exclusive and later than --start, and --timeframe cannot
be combined with them:

```sh
python3 experimental/dashboard/live.py --log /path/to/events.csv \
  --start 2026-10-19 --end 2026-10-26
```

Generated/as-of time is shown. Records at or after the earlier of generation
time and requested end are excluded. Future portions are not observations.
Presets move at local midnight (previous-week on Monday); custom dates stay
fixed. Changing actual bounds resets the event cache and rereads available
logs **once**, incrementally under the normal budget. Re-selecting identical
bounds does not reread them.

## Snapshot and manual historical dump

--once prints a deterministic, ordered plain-text snapshot, not the compact
screen. Non-TTY and dumb-terminal fallback do the same. Same input state,
cutoff and sampled service status produce the same output; generation time is
intentionally included. Dumps contain UTC generation, explicit range with
offsets/timezone, effective cutoff, complete selected totals, top N plus Other,
selftest/future exclusions, per-source counts, issues, warnings and coverage.
No raw IP, URI, query, UA or reason is emitted.

```sh
python3 experimental/dashboard/live.py --log /path/to/events.csv \
  --timeframe previous-week --once

# NEW private file (0600); existing files AND symlinks are refused.
python3 experimental/dashboard/live.py --log /path/to/events.csv \
  --timeframe previous-week --top 10 --export ./immution-2026-W43.txt

python3 experimental/dashboard/live.py --log /path/to/events.csv \
  --start 2026-10-19 --end 2026-10-26 --export ./immution-custom.txt
```

--export FILE implies a single snapshot, writes no dashboard to stdout and
does not create parent directories. Choose fresh filenames: no overwrite flag.
Shell redirection follows shell overwrite rules; use --export for no-clobber.
Host aggregates can still be private: review before sharing. **No scheduled
archival, cron or service is created.**

## Coverage and bounded work

Counts are parsed gate event records, not all HTTP requests, bots, verified
sites protected or effectiveness. blocked and would_block (allowed) remain
separate. Exact known selftest host+URI+UA markers are excluded/reported, but
spoofable. Parsed-event cache retains salted IP digests, not raw IP/URI/UA or
reasons. A bounded partial-record buffer can temporarily hold unparsed input;
it is never dumped.

Numeric and YYYYMMDD rotations, optionally gzip, are recognized. No legacy
blocked.csv or missing historical data is synthesized. Budget: **8 MiB
decompressed per refresh**, **128 descriptors**, **300000 selected-range
events**. A snapshot/export performs one refresh and may therefore show
CATCHING UP / INCOMPLETE on large histories. It does not silently force a full
scan to manufacture completeness. Interactive refreshes catch up. In-memory
summaries/top rankings are cached between refreshes; normal ticks read appended
bytes, not all historical bytes again.

Simple renames retain the open inode. When a retained inode disappears (for
example when numbered archives advance and are compressed), the gate view is
rebuilt from the available files under the same per-refresh budget. A plain
rotation and its temporary gzip twin count once. Counts may fall if a file is
no longer retained; the view is evidence from available files, not a ledger.
Copytruncate is racy and flagged; rapid truncate-and-regrow can evade detection.
Bad gzip/DEFLATE produces READ ERROR without stopping healthy files. Partial
records wait for newline; multiline/malformed records are skipped visibly.
Only regular files are read (including symlinks resolving to regular files).
FIFOs, directories and devices are skipped with NONREGULAR source warnings;
nonblocking open plus an opened-inode check also prevents a FIFO substituted
after discovery from hanging refresh (reported as UNREADABLE). Gzip input
descriptors are owned and closed by the reader. This does not promise bounded
wall-clock I/O on a stalled filesystem.
Empty/wrong headers, missing/unreadable sources and capacity/read/file/rotation
limits stay explicit.

**History/coverage always UNKNOWN.** Dates with parsed event evidence are shown,
but no records can mean idle traffic OR missing logs; neither gaps nor
completeness are inferred. Evidence on every date does not prove continuity.
Retention loss, logging failures and gate coverage cannot be reconstructed.
Service samples are not a follower heartbeat. No production-count audit implied.

## MB saved

MB RISPARMIATI: N/D stays prominent by default: events.csv has no byte evidence.
No heuristic defaults are imported. BOTH optional integers --baseline-bytes N
and --block-bytes N (0..10^15) enable an explicit **STIMA**: blocked records *
(baseline - block bytes) / 1,000,000. Negative estimates stay negative. Selected
range/Host applies; monitor and selftest records save no bytes. This is not
measured network traffic. Three ASCII digit rows appear only when height AND
width suffice, never causing scrolling.

## Verification and deployment boundary

Gate CSV discovery filters numeric rotation names (optionally `.gz`) before
selecting at most 128 candidates per source, including the active file. Unrelated
backup/temporary names do not consume slots or trigger a rotation-limit warning.
Selection retains its existing lexicographic order; the global open-file cap,
read budget and incremental inode tracking are unchanged. A real rotation limit
still reports INCOMPLETE; this is not evidence of complete log history.

```sh
python3 -m unittest discover -s experimental/dashboard -v
node experimental/dashboard/test_ui.cjs
./scripts/check-release.sh
```

See [synthetic compact/dump demo](COMPACT_DEMO.txt). PTY tests cover 80x24,
presets, navigation, help, resize, colors and terminal restoration. Regressions
cover DST, exclusive ends, cache switching, gzip rotations, incomplete history,
totals conservation, sanitized/no-clobber exports and bounded viewports. They
use no production logs and do not certify every terminal emulator visually.

This expansion stays branch/PR-only until separately approved for merge/deploy.
Future additive/versioned installation must copy all three runtime modules,
with launcher rollback. Do not modify engine, gate, logs, Apache or services.
Production validation must separately verify SHA, SSH PTY and service identities.

## Opt-in daily visits estimate (review candidate)

`--access-log SITE=PATH` adds explicitly mapped selected-vhost Apache Combined
logs; no Apache discovery occurs by default. The card says **STIMA BROWSER**,
never exact humans/people, with separate ambiguous, declared bot/tool, scanner
and recognized internal groups. Absent/empty/unusable data says N/D; history is
always UNKNOWN and detected input problems say INCOMPLETE. Today is the
existing default Rome calendar day; other ranges retain daily breakdowns in
`--once`/`--export`. Counts only, no identity/path/UA export or new tracking.

See [metric, configuration, limits and privacy](../../docs/DASHBOARD_VISITS.md).
Copy all **five** runtime modules: live.py, presentation.py, cockpit.py, timeframes.py,
traffic.py. Engine, gate and installation scripts are unchanged.


### ASCII bars and explicit demo

Run `python3 experimental/dashboard/live.py --demo --once` for the real 80x24
renderer with DATI SINTETICI, or omit --once for interactive demo. Category bars
share a stated integer groups-per-# scale; '+' is a partial cell, '-' unused
space. HTTP totals are not on the groups scale. Gate/top-Host bars scale B only;
M is allowed monitor traffic. Other preserves hidden counts. Missing input is
N/D without a bar; UNKNOWN/INCOMPLETE never disappear. Defaults inherit the SSH
terminal theme. See [ASCII verification and actual output](../../docs/ASCII_DASHBOARD_20261110.md).

### Transient traffic-source read errors

A changed source is scanned under existing budgets. If reading fails, the
snapshot reports INCOMPLETE; subsequent caller refreshes may retry after at
least 30 monotonic seconds even if source metadata are unchanged. Successful
snapshots remain cached. There is no background retry or sleep, and a retry
rebuilds the bounded snapshot rather than adding duplicate observations.

### ASCII cockpit (23 November candidate; NOT deployed)

The interactive viewport is now a framed cockpit: KPI deck, independent group
and block scales, sorted mapped sites and reserved coverage/range/controls.
80x24 uses 79 printable columns (last terminal column reserved for curses).
Wide screens expand panels; 40x14 uses a compact frame; tiny screens prioritize
synthetic label, coverage and quit. Hidden sites are disclosed, not dropped.
`v` changes instrument priority; `?` replaces charts with help. All keys,
collectors and the full `--once` / `--export` audit dump are unchanged.
Missing observations stay N/D; browser groups are estimated sessions, not people.
Default terminal palette is inherited. Daily detail is in the full dump, not
squeezed into the cockpit. Requires cockpit.py beside the other modules.

Offline review: run `python3 experimental/dashboard/live.py --demo` or append
`--once`. This does not read production logs or probe services. No rollout is
authorized by this source change. A future rollout must copy all five runtime
modules together into a new versioned directory, preserve the previous launcher
and version, verify an agreed fixed cutoff and obtain separate authorization.

#### Cockpit follow-up: savings and hidden hosts

Explicit byte assumptions now use the same Decimal calculation in compact,
tiny (when enough rows fit) and full layouts. `N/D` is reserved for unavailable
assumptions, never substituted for a configured zero, positive or negative
estimate. The compact label is `MB STIMA:`. At 80x24 the instruments, three site
rows and coverage/footer consume all 24 rows; savings use numeric text there.
At height >=27, three additional ASCII digit rows are shown if the number fits
the available width (and help is closed). These rows do not displace sites or
warnings. Hidden/monitor-only claimed Hosts retain explicit Other host count,
blocked and allowed-monitor totals, separately from mapped traffic sites.

### Compact traffic categories

At 40x14 (39 usable columns) and larger compact layouts, the previously
unused fourth detail row shows Scanner and Interne separately, alongside
Amb and Bot UA. Empty mapped sources show N/D, not observed zero.
Below 14 rows those extra categories remain elided; use --once for details.
Help still replaces detail rows; this changes no aggregation or source policy.

Compact cockpit health: at 15 or more terminal rows, the compact layout shows
`Stato:` (including in help), using a spare row without replacing traffic counts,
coverage or savings. At 14 rows and below, health remains available in `--once`
or the full-size layout. Status is the existing probe result, not a new probe
or a claim that log coverage is complete.

### Compact service detail follow-up (26 November)

At >=16 rows the compact cockpit puts Immution and Apache probe results on
separate rows, preventing a healthy first service from hiding a failed or unknown
second service. Both ActiveState/SubState strings are retained; this adds no
probe or inferred health. At 15 rows the existing single bounded status row
remains; below 15 rows status is elided. Arbitrary/demo messages stay one row.
Long individual states can still be truncated: --once provides full detail.

Backlog: compact second-service visibility implemented on the PR27 source base;
awaiting draft review. No rollout or release gate is completed by this change.

### Wide mapped-site labels (26 November nightly)

Full cockpit site labels now grow beyond the baseline 28 columns as terminal
width increases past 79 usable columns. This distinguishes long mappings with
a shared prefix without hiding numeric columns. The 79-column and compact
layouts are unchanged; overlong names still use ~ and --once is the fallback.
No counts, mappings, source policy or coverage semantics change.

Backlog: wide-label truncation reproduced and fixed with synthetic mappings;
awaiting draft review alongside PR14–28. No merge or rollout authorized.

### Literal request-target controls (27 November nightly)

Combined records with literal ASCII control characters (C0 or DEL) in the
request target now count as unparseable/INCOMPLETE, not usable page evidence.
Validation runs before URL parsing, which otherwise removes leading C0 bytes.
Normal percent-encoded targets remain accepted; no raw target is retained.
Synthetic malformed input previously contributed to HTTP/session observations.

Backlog: reproduced and fixed literal-target normalization gap on PR29 base.
Review source/CI stack PR14–29 plus this candidate; no rollout authorized.
This does not identify attackers or change bot classification heuristics.

### Source-wide history disclosure (28 November nightly)

The full --once/--export report now explicitly labels history-date evidence and
future-record exclusions as source-wide across all claimed Hosts, including
selftest records. These fields describe available source-file observations even
when a Host filter has no events; they are not selected-site traffic evidence.
No dates, counts, selftest exclusions, or UNKNOWN/idle-or-gaps semantics change.

Backlog: scope disclosure verified with other-Host and selftest-only dates and
a missing selected Host. Review stack PR14–30 plus this candidate. Production
coverage and release gates remain pending; no rollout authorized.

### Full cockpit service-state visibility (29 November)

The full cockpit now dedicates its health row to service results. The redundant
History UNKNOWN prefix previously clipped Apache's state at 80x24 when Immution
was activating/auto-restart. Coverage remains explicitly UNKNOWN in its panel;
no probe, count, or history semantics change. Arbitrarily long states can still
truncate; --once remains the full-detail fallback.

Backlog: full-layout service truncation reproduced and fixed on PR31 base;
awaiting draft review. PR28's compact behavior is preserved. No rollout authorized.

### Narrow full-height terminals (29 November nightly)

At 70–78 usable columns the cockpit now selects the compact deck even with
24 or more rows. The full site table requires 79 columns: previously its HTTP
header and values were clipped at these intermediate widths. Compact Browser
and HTTP totals, coverage, controls and service rows remain available; mapped
site detail remains available via --once. The 79-column baseline is unchanged.

Backlog: intermediate-width table overflow reproduced and fixed on PR32 base.
Awaiting draft review; no rollout or production coverage claim.

### Literal referrer controls (30 November nightly)

Combined records containing literal C0 or DEL bytes in the referrer now count
as unparseable/INCOMPLETE rather than browser navigation evidence. URL parsing
can otherwise discard tabs or leading controls and falsely recognize a same-site
referrer. Normal percent-encoded URL characters remain accepted. No raw referrer
is persisted, no new dependency/probe is added, and target policy is unchanged.

Backlog: reproduced three malformed-referrer cases and fixed on PR33 source.
Review pending; source coverage and rollout remain unverified/unauthorized.

### Technical endpoint boundaries (1 December)

Page heuristics exclude /api, /health and /metrics themselves and their slash
subtrees, not unrelated names such as /healthcare or /metrics-guide. Previously
those legitimate page names lost browser-compatible evidence, while /api itself
could contribute. HTTP observations remain unchanged; categories remain estimates
not people, coverage remains UNKNOWN/INCOMPLETE and bot/probe precedence is intact.

Backlog: reproduced three boundary failures with synthetic two-page sessions;
fixed on PR34 base, pending draft review. Endpoint roles are still heuristic,
not application-specific knowledge; no rollout or production verification.

### Request-target fragments (1 December nightly)

Literal fragment delimiters in request targets now count as unparseable and
INCOMPLETE, not browser-page evidence. Previously URL parsing silently dropped
fragments, including a bare trailing #. Encoded %23 path/query data and referrer
fragments remain accepted. No raw target persists; coverage remains UNKNOWN,
session estimates are not people, and bot/internal precedence is unchanged.

Backlog: three synthetic fragment regressions reproduced and fixed on PR35 base.
Pending review; no production verification or rollout. Other URI validity rules
remain heuristic and this does not introduce a full HTTP parser.
