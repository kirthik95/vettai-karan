# recon.sh

Automated reconnaissance pipeline for bug bounty work. One command takes a domain
from subdomain enumeration through crawling, JS analysis, and vulnerability
scanning, pushing critical findings to Telegram as they land.

```
subdomains -> resolve -> probe -> crawl -> JS discovery -> secret scan
                            \                                  \
                             shodan IPs -> probe -> crawl       nuclei / dalfox / gf
```

Twenty-one steps, resumable, rate-limited, and scope-filtered so it does not
wander onto hosts outside your program.

Requires **bash 4+** (bash 5 recommended). Linux or WSL.

---

## Contents

- [Requirements](#requirements)
- [Install](#install)
- [Configuration](#configuration)
- [Telegram setup](#telegram-setup)
- [Usage](#usage)
- [Pipeline reference](#pipeline-reference)
- [Output files](#output-files)
- [Passive mode](#passive-mode)
- [Resume and dry run](#resume-and-dry-run)
- [Tuning](#tuning)
- [Troubleshooting](#troubleshooting)
- [Scope and authorization](#scope-and-authorization)

---

## Requirements

### Required

The script exits before doing anything if any of these is missing.

| Tool | Used for |
|---|---|
| `subfinder` | Passive subdomain enumeration |
| `assetfinder` | Second subdomain source |
| `katana` | Crawling live hosts and IP endpoints |
| `httpx` | HTTP probing, sensitive-file discovery |
| `shodan` | IP enumeration via TLS certificate search |
| `uro` | URL deduplication |
| `nuclei` | XSS fuzzing, JS exposures, main vulnerability scan |
| `trufflehog` | GitHub org secret scanning |
| `curl` `jq` | crt.sh, Wayback CDX, Telegram |
| `sed` `grep` `sort` `uniq` `tee` `awk` `xargs` | Standard userland |

### Optional

Each is detected at startup. Missing ones are skipped with a warning; the run
continues.

| Tool | Adds | Cost of skipping |
|---|---|---|
| `dnsx` | Resolves subdomains before probing | httpx probes dead hosts — noticeably slower on large scopes |
| `gau` | Historical URLs, paginated | Falls back to a raw CDX `curl`, which is slower and can stall |
| `waybackurls` | Historical URLs | Same fallback |
| `gf` | Tags URLs by vuln class; `gf/xss.txt` narrows the fuzzing surface | XSS steps fuzz the entire URL list instead |
| `dalfox` | Second XSS engine alongside nuclei | Step 14 skipped entirely |
| `subjs` | Pulls `<script src>` references off live hosts | Fewer JS files found — only what the crawler saw |
| `jsecrets` | Third secret-extraction engine over the JS list | Step 7 skipped; SecretFinder and nuclei exposures still cover JS |

SecretFinder is a Python script rather than a binary, configured through
`SECRETFINDER_PATH` (see [Configuration](#configuration)).

---

## Install

### Go tools

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/tomnomnom/assetfinder@latest
go install -v github.com/tomnomnom/waybackurls@latest
go install -v github.com/tomnomnom/gf@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/lc/subjs@latest
go install -v github.com/hahwul/dalfox/v2@latest
```

Make sure `~/go/bin` is on your `PATH`.

### Python tools

```bash
pip install uro shodan
shodan init <YOUR_SHODAN_API_KEY>
```

### TruffleHog

```bash
curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
  | sh -s -- -b /usr/local/bin
```

### jsecrets (optional)

`jsecrets` has no single canonical upstream. If you already have a build you
trust, put it on your `PATH` and step 7 will use it. Otherwise leave it out —
the step warns and skips, and steps 17 and 18 cover the same ground.

Do not install it from a repository you have not vetted. The name is generic
enough to be worth typosquatting, and this pipeline runs with your Shodan key
and any tokens in the environment.

### gf patterns

`gf` ships without patterns. Install a set and confirm `xss` exists — the
pipeline uses it directly:

```bash
git clone https://github.com/1ndianl33t/Gf-Patterns ~/Gf-Patterns
mkdir -p ~/.gf && cp ~/Gf-Patterns/*.json ~/.gf/
gf -list | grep xss
```

### SecretFinder

```bash
git clone https://github.com/m4ll0k/SecretFinder ~/tools/SecretFinder
pip install -r ~/tools/SecretFinder/requirements.txt
export SECRETFINDER_PATH=~/tools/SecretFinder/SecretFinder.py
```

### Nuclei templates

```bash
nuclei -update-templates
```

The script defaults to `/home/sks/.local/nuclei-templates`. If yours live
elsewhere, set `NUCLEI_TEMPLATES_DIR`. Confirm both subpaths exist:

```bash
ls "$NUCLEI_TEMPLATES_DIR/dast/vulnerabilities/xss"
ls "$NUCLEI_TEMPLATES_DIR/http/exposures"
```

Missing template directories produce a warning and skip that step rather than
failing the run.

---

## Configuration

Everything is environment-overridable. Nothing needs editing inside the script.

### Paths

| Variable | Default | Effect |
|---|---|---|
| `NUCLEI_TEMPLATES_DIR` | `/home/sks/.local/nuclei-templates` | Base template directory; the two below derive from it |
| `NUCLEI_XSS_TEMPLATES` | `$NUCLEI_TEMPLATES_DIR/dast/vulnerabilities/xss` | DAST XSS templates (step 13) |
| `NUCLEI_EXPOSURES` | `$NUCLEI_TEMPLATES_DIR/http/exposures` | Exposure templates for JS files (step 17) |
| `SECRETFINDER_PATH` | *(unset)* | Path to `SecretFinder.py`. Unset means step 18 is skipped |

### Performance

| Variable | Default | Effect |
|---|---|---|
| `THREADS` | `50` | Internal threads for httpx and nuclei |
| `RATE` | `30` | Requests per second cap across httpx, nuclei, katana |
| `TIMEOUT` | `10` | Per-request timeout, seconds |
| `PARALLEL_JOBS` | `8` | `xargs -P` fan-out for per-domain work |
| `KATANA_DEPTH` | `3` | Crawl depth |
| `KATANA_CONC` | `10` | Katana concurrency and parallelism |
| `SHODAN_LIMIT` | `1000` | Max results per Shodan query |
| `CURL_MAX_TIME` | `60` | crt.sh timeout, seconds |
| `CDX_MAX_TIME` | `180` | Wayback CDX timeout, seconds |

### Tool-specific

| Variable | Default | Effect |
|---|---|---|
| `GF_PATTERNS` | `xss ssrf sqli lfi rce idor redirect ssti interestingparams debug_logic` | Patterns run in step 12 |
| `SUBJS_CONC` | `10` | subjs concurrency |
| `SUBJS_ALLOW_THIRD_PARTY` | `false` | Keep off-scope CDN JS in the pipeline |
| `SECRETFINDER_MAX` | `500` | Max JS files scanned by SecretFinder |
| `DALFOX_WORKERS` | `30` | Dalfox concurrent workers |
| `DALFOX_DELAY` | `0` | Milliseconds between dalfox requests |
| `DALFOX_EXTRA_ARGS` | `--skip-bav` | Extra dalfox flags |
| `DALFOX_BLIND_URL` | *(unset)* | Blind XSS callback. See [Scope and authorization](#scope-and-authorization) |

### Notifications

| Variable | Default | Effect |
|---|---|---|
| `TELEGRAM_BOT_TOKEN` | *(unset)* | Bot token. **Secret** |
| `TELEGRAM_CHAT_ID` | *(unset)* | Destination chat |
| `NOTIFY_MAX_LINES` | `15` | Finding lines shown per message |
| `TELEGRAM_API_BASE` | `https://api.telegram.org` | Override for testing |

Both token and chat ID must be set or notifications stay off. They never fire
during a dry run.

---

## Telegram setup

**1. Create the bot.** Message **@BotFather**, send `/newbot`, pick a display
name and a username ending in `bot`. You get a token like
`8123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw`.

**2. Find the chat ID.** Send your bot a `/start` first — bots cannot open a
conversation. Then:

```bash
TOKEN='8123456789:AAHdq...'
curl -s "https://api.telegram.org/bot$TOKEN/getUpdates" \
  | jq '.result[].message.chat | {id, type, title}'
```

- Private chat: positive number, e.g. `987654321`
- Group: negative, e.g. `-4123456789`
- Supergroup or channel: starts `-100`. Channels need the bot added as **admin**

An empty `result` means you have not messaged the bot, or another process
already consumed the updates.

**3. Verify.**

```bash
curl -s "https://api.telegram.org/bot$TOKEN/sendMessage" \
  --data-urlencode "chat_id=987654321" \
  --data-urlencode "text=recon.sh test" | jq .ok
```

`true` means it works. `403` means the bot cannot write to that chat — you
skipped `/start`, or it is not an admin in the channel.

**4. Export.**

```bash
# ~/.bashrc or a sourced env file. Not in this repo.
export TELEGRAM_BOT_TOKEN='8123456789:AAHdq...'
export TELEGRAM_CHAT_ID='987654321'
```

Startup logs `Telegram notifications: on (chat ...)` when both are set.

### What gets pushed

| Trigger | Filter |
|---|---|
| Nuclei XSS findings (step 13) | `[critical]` / `[high]` |
| Dalfox findings (step 14) | `[POC]` lines |
| TruffleHog (step 15) | Verified results only — `Unverified` is excluded |
| Nuclei JS exposures (step 17) | `[critical]` / `[high]` |
| SecretFinder (step 18) | All hits |
| jsecrets (step 7) | All hits |
| Nuclei main scan (step 20) | `[critical]` / `[high]` |
| Run complete (step 21) | Summary card |

Sent findings are recorded in `.state/notified`, so resuming a run does not
resend what you already received.

The token is a full credential — anyone holding it controls the bot. Keep it out
of this directory and out of version control. If it leaks, `/revoke` in BotFather
invalidates it immediately.

---

## Usage

```
./recon.sh [options]
```

| Flag | Meaning |
|---|---|
| `-u <domain>` | Target domain. Repeatable |
| `-t <file>` | File of target domains, one per line. `#` comments and blanks ignored |
| `-g <orgs>` | Comma-separated GitHub orgs for TruffleHog |
| `-o <dir>` | Output directory. Default `recon_<timestamp>` |
| `-c <n>` | Parallel jobs for per-domain fan-out |
| `-R <n>` | Requests per second. Default 30 |
| `-r` | Resume, skipping steps already complete |
| `-n` | Dry run — print the plan, send nothing |
| `-p` | Passive only — nothing is sent to target infrastructure |
| `-h` | Help |

### Examples

Single target:

```bash
./recon.sh -u example.com
```

Multiple targets from a file, with GitHub org scanning:

```bash
./recon.sh -t scope.txt -g acme-corp,acme-labs
```

Check the plan before spending requests:

```bash
./recon.sh -u example.com -n
```

Resume after an interruption — without `-o` it picks the newest `recon_*`
directory and recovers the target list from it:

```bash
./recon.sh -r
./recon.sh -r -o recon_20260910_101500
```

Throttled for a program with strict rate limits:

```bash
./recon.sh -u example.com -R 20 -c 2
```

Fully configured run:

```bash
export TELEGRAM_BOT_TOKEN='...' TELEGRAM_CHAT_ID='...'
export SECRETFINDER_PATH=~/tools/SecretFinder/SecretFinder.py
export NUCLEI_TEMPLATES_DIR=~/nuclei-templates
./recon.sh -u example.com -g acme-corp
```

---

## Pipeline reference

| # | Step | Tool | Input | Output |
|---|---|---|---|---|
| 1 | Subdomain enumeration | subfinder, assetfinder, crt.sh | targets | `sub.txt` |
| 2 | DNS resolution | dnsx *(optional)* | `sub.txt` | `sub-resolved.txt` |
| 3 | HTTP probing | httpx | `sub-resolved.txt` | `httpx.txt` |
| 4 | Crawling and archives | katana, gau/waybackurls/CDX | `httpx.txt`, targets | `urls.txt` |
| 5 | JS discovery | subjs *(optional)* | `httpx.txt` | `subjs.txt` |
| 6 | JS extraction | grep | `urls.txt` + `subjs.txt` | `jsf.txt` |
| 7 | Secret scan | jsecrets *(optional)* | `jsf.txt` | `jsecrets_output.txt` |
| 8 | IP enumeration | shodan | targets | `ip.txt` |
| 9 | IP probing | httpx | `ip.txt` | `ip-httpx.txt`, `MAJOR-HTTPX.txt` |
| 10 | IP crawling | katana, uro | `ip-httpx.txt` | `IP-uro.txt`, `IPjs.txt` |
| 11 | URL merge | uro | `IP-uro.txt` + `urls.txt` | `main-uro.txt` |
| 12 | Pattern tagging | gf *(optional)* | `main-uro.txt` | `gf/*.txt` |
| 13 | XSS fuzzing | nuclei `-dast` | `gf/xss.txt` or `main-uro.txt` | `xss-nuke.txt` |
| 14 | XSS scan | dalfox *(optional)* | `gf/xss.txt` or `main-uro.txt` | `dalfox.txt` |
| 15 | GitHub secrets | trufflehog | `-g` orgs | `trufflehog.txt` |
| 16 | JS merge | — | `jsf.txt` + `IPjs.txt` | `main-js.txt` |
| 17 | JS exposures | nuclei | `main-js.txt` | `nuclei-js.txt` |
| 18 | Secret scan | SecretFinder *(optional)* | `main-js.txt` | `secretfinder.txt` |
| 19 | Sensitive files | httpx | `MAJOR-HTTPX.txt` × 62 paths | `ONE-liner2.txt` |
| 20 | Main scan | nuclei | `MAJOR-HTTPX.txt` | `NUKE-MAIN.txt` |
| 21 | Summary | — | all | `SUMMARY.txt` |

Steps marked *(optional)* skip cleanly when their tool is absent.

### Design notes

**Hosts are probed once.** Step 3 establishes the live host list with its correct
scheme; everything downstream reuses it. Katana crawls only confirmed-live hosts
rather than trying `http://` and `https://` against every raw subdomain.

**gf narrows the fuzzing surface.** When `gf/xss.txt` exists, steps 13 and 14
fuzz that instead of the full URL corpus — far fewer requests for a better hit
rate. Without `gf`, both fall back to `main-uro.txt`.

**Out-of-scope hosts are filtered twice.** Subdomain results are matched against
the target domains, and archive URLs against a URL-shaped scope regex. subjs
output is filtered too, since it otherwise pulls third-party CDN scripts into a
list that later gets actively scanned.

---

## Output files

Everything lands in `recon_<timestamp>/` (or your `-o` directory).

| File | Contents |
|---|---|
| `SUMMARY.txt` | Asset counts, finding counts, nuclei severity breakdown, top critical/high hits |
| `recon.log` | Full timestamped log of the run |
| `sub.txt` | All discovered subdomains, deduplicated, in scope |
| `sub-resolved.txt` | Subdomains that resolve |
| `httpx.txt` | Live hosts with confirmed scheme |
| `urls.txt` | Crawled and archived URLs, scope-filtered |
| `subjs.txt` | JS URLs from `<script src>` references |
| `jsf.txt` | JS files from URLs and subjs |
| `main-js.txt` | `jsf.txt` plus JS found on IP endpoints |
| `ip.txt` | Shodan IPs |
| `ip-httpx.txt` | Live IP endpoints |
| `MAJOR-HTTPX.txt` | Live hosts and live IP endpoints combined |
| `IP-uro.txt` / `IPjs.txt` | Endpoints and JS from IP crawling |
| `main-uro.txt` | Full deduplicated URL list — the fuzzing corpus |
| `gf/*.txt` | URLs tagged by vuln class. Empty patterns are removed |
| `xss-nuke.txt` | Nuclei DAST XSS findings |
| `dalfox.txt` | Dalfox findings |
| `jsecrets_output.txt` | jsecrets hits |
| `secretfinder.txt` | SecretFinder hits, as `<js url> :: <finding>` |
| `nuclei-js.txt` | Exposure findings in JS |
| `ONE-liner2.txt` | Sensitive files, filtered to interesting status codes |
| `NUKE-MAIN.txt` | Main nuclei scan, critical/high/medium |
| `trufflehog.txt` | GitHub org secrets |
| `.state/` | Resume markers, target list, notification history |

---

## Passive mode

`-p` restricts the run to third-party sources. Nothing the script sends reaches
the target's infrastructure — no HTTP probing, no crawling, no DNS resolution,
no scanning. Useful when a program prohibits automated scanning, when you are
building an asset inventory before asking for permission, or when you want to
know what is publicly exposed without touching anything.

```bash
./recon.sh -u example.com -p
```

### What runs

| # | Step | Source contacted |
|---|---|---|
| 1 | Subdomain enumeration | subfinder APIs, crt.sh — third-party |
| 4 | Archive URLs | archive.org / gau — katana disabled |
| 6 | JS extraction | local; lists JS URLs, fetches none |
| 8 | Shodan | Shodan's database |
| 11 | URL merge | local |
| 12 | gf tagging | local |
| 15 | TruffleHog | GitHub |
| 16 | JS list merge | local |
| 21 | Summary | local |

### What is skipped

Steps 2, 3, 5, 7, 9, 10, 13, 14, 17, 18, 19 and 20 — every step that sends a
packet to the target. Each logs `skipped (passive mode)` rather than silently
doing nothing.

DNS resolution is deliberately excluded. Lookups reach the target's
authoritative nameservers and appear in their logs, so `dnsx` would break the
guarantee. The trade-off is that `sub.txt` is a candidate list, not a confirmed
one.

### Output

An asset inventory: subdomains, archived URLs, the JS URL list, gf-tagged
candidates, Shodan IPs, and GitHub secrets. Everything except live-host
confirmation and vulnerability findings.

### Mixing modes

A passive run records `.state/mode`. Resuming that directory in active mode
discards the step markers and starts over, because a passive step 4 fetched
archives but never crawled — treating it as complete would silently skip the
crawl. You will see:

```
[!] Output dir was produced by a passive run, resuming as active.
[!] Discarding step markers - partial steps would otherwise be treated as complete.
```

---

## Resume and dry run

### Dry run

`-n` prints what every step would do and exits without sending a single request.
Notifications are suppressed. Use it to confirm template paths and target parsing
before committing to a long scan.

### Resume

Each completed step writes `.state/NN.done`. With `-r`, finished steps are
skipped:

```bash
./recon.sh -r                          # newest recon_* directory
./recon.sh -r -o recon_20260910_101500 # a specific one
```

Targets are recovered from `.state/targets`, so `-u` is optional when resuming.

Findings already pushed to Telegram are recorded in `.state/notified` and are not
resent — but genuinely new findings from a re-run step still are.

### Version guard

`.state/version` records the pipeline version. Step numbering has changed as
steps were added, so resuming a directory written by an older version would skip
the wrong work. When the versions differ the script warns, discards the stale
markers, and starts from step 1:

```
[!] Output dir was written by a different script version (steps were renumbered).
[!] Discarding stale step markers - this run starts from step 1.
```

That is expected on directories from an earlier version, not an error.

---

## Tuning

**Rate limiting.** `RATE` (or `-R`) caps requests per second for httpx, nuclei,
and katana. The default is a deliberately conservative **30** — slow, but
unlikely to get you rate-limited, blocked, or flagged as an attack on a target
you have not scanned before. Raise it with `-R` once you know how the target
behaves and the program permits it. When a program states a limit, stay below
it; `-R 10 -c 2` is a safe posture for a strict one.

**Parallelism.** `PARALLEL_JOBS` (or `-c`) controls how many domains are worked
concurrently. It multiplies against each tool's own threading, so raising both
`-c` and `THREADS` compounds. Raise one at a time.

**Large scopes.** Install `dnsx` before anything else — dropping dead hosts
before probing is the single biggest win. `gf` is second, because it shrinks the
fuzzing corpus that steps 13 and 14 iterate.

**SecretFinder.** One Python process per JS file. `SECRETFINDER_MAX=500` bounds
the runtime; the warning tells you how many were skipped, so watch for it if you
care about full coverage.

**Crawl depth.** `KATANA_DEPTH=3` is a reasonable default. Depth 4+ grows the URL
corpus sharply, and every later step iterates it.

---

## Troubleshooting

**`Missing required tools: ...`** — a required tool is not on `PATH`. If you
installed Go tools, confirm `~/go/bin` is in `PATH`.

**`XSS template dir not found`** / **`Exposures template dir not found`** — check
`NUCLEI_TEMPLATES_DIR` points at your actual templates and that the `dast/…/xss`
and `http/exposures` subpaths exist. Run `nuclei -update-templates`. The step
skips rather than failing the run.

**`SECRETFINDER_PATH not set`** — expected if you have not installed
SecretFinder. Set it to your `SecretFinder.py` to enable step 18.

**`subjs not installed`, `dalfox not installed`, `gf not installed`** — those
steps skip. Install the tool if you want them.

**Zero subdomains found** — verify the target parsed correctly (`-n` prints it),
and test crt.sh directly:
`curl -s "https://crt.sh/?q=%25.example.com&output=json" | jq length`.
Note the scope filter drops anything not under a target domain, which is
intentional.

**Run stalls at step 4** — the Wayback CDX fallback is slow on large domains and
capped by `CDX_MAX_TIME` (180s per domain). Installing `gau` or `waybackurls`
avoids that path entirely.

**Telegram silent** — startup logs `Telegram notifications: off` unless both
variables are set. `off` means one is empty. If it says `on` but nothing arrives,
test the token and chat ID with the `sendMessage` curl above. Note that findings
already sent are suppressed by `.state/notified`.

**Nothing in `ONE-liner2.txt`** — step 19 filters to interesting status codes
(200, 201, 204, 301, 302, 401, 403, 500). An empty file means no sensitive paths
responded interestingly, which is the common case.

---

## Scope and authorization

Only run this against targets you are authorized to test — a bounty program that
lists them in scope, or a written engagement. Automated recon at these rates is
indistinguishable from an attack in a defender's logs.

**Scope filtering is on by default.** Subdomain and URL results are matched
against your `-u` / `-t` targets before anything is scanned. Wayback in
particular returns third-party hosts that are not yours to touch.

**Third-party JS.** `subjs` finds CDN-hosted scripts. Those are dropped by
default because the JS list feeds an active nuclei scan at step 17.
`SUBJS_ALLOW_THIRD_PARTY=true` includes them — better secret coverage when a
target's keys sit in a CDN bundle, at the cost of actively scanning
infrastructure outside your program.

**Blind XSS.** `DALFOX_BLIND_URL` is unset by default. When set, dalfox sends
payloads designed to fire later in someone else's browser — often an
authenticated staff session — reporting to a third-party collector. Several
programs prohibit this outright and others require a specific handle in the
payload. Confirm the policy before enabling it.

**Findings leaving your machine.** Telegram messages contain a client's
vulnerable URLs with severity labels, stored on Telegram's servers. Prefer a
private chat over a shared group, and check whether the program's disclosure
terms permit transmitting findings through third-party services.

**Rate limits are a rule, not a suggestion.** When a program specifies one,
`-R` it below that number.
