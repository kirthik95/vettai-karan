#!/usr/bin/env bash
# ----------------------------------------------------------------------
#  recon.sh - Automated recon pipeline for bug bounty hunters
#
#  Requires: bash 4+ (bash 5 / Linux / WSL recommended)
#
#  Usage:
#    ./recon.sh -u example.com
#    ./recon.sh -t domains.txt -g org1,org2
#    ./recon.sh -u example.com -c 16 -R 300
#    ./recon.sh -r -o recon_20260910_101500     # resume an interrupted run
#    ./recon.sh -u example.com -n               # dry run, prints the plan
#
#  Template locations and tuning are environment-overridable, e.g.:
#    NUCLEI_TEMPLATES_DIR=~/nuclei-templates ./recon.sh -u example.com
#
#  Telegram alerts for critical/high findings (both variables required):
#    export TELEGRAM_BOT_TOKEN=...   # secret - keep out of this file and git
#    export TELEGRAM_CHAT_ID=...
#
#  gf is optional. When installed, its xss pattern narrows the DAST fuzzing
#  surface; when absent, the full URL list is fuzzed instead.
# ----------------------------------------------------------------------

set -euo pipefail

if (( BASH_VERSINFO[0] < 4 )); then
    printf 'This script requires bash 4+ (bash 5 recommended). Found %s\n' "${BASH_VERSION}" >&2
    exit 1
fi

# ----------------------------------------------------------------------
# Configuration (override via environment)
# ----------------------------------------------------------------------
NUCLEI_TEMPLATES_DIR="${NUCLEI_TEMPLATES_DIR:-/home/sks/.local/nuclei-templates}"
NUCLEI_XSS_TEMPLATES="${NUCLEI_XSS_TEMPLATES:-$NUCLEI_TEMPLATES_DIR/dast/vulnerabilities/xss}"
NUCLEI_EXPOSURES="${NUCLEI_EXPOSURES:-$NUCLEI_TEMPLATES_DIR/http/exposures}"
GF_PATTERNS="${GF_PATTERNS:-xss ssrf sqli lfi rce idor redirect ssti interestingparams debug_logic}"

# Dalfox. DALFOX_BLIND_URL is left unset on purpose: blind XSS payloads fire
# later in someone else's browser and report to a third-party collector, which
# some programs forbid. Set it only when the program's policy allows it.
DALFOX_WORKERS="${DALFOX_WORKERS:-30}"
DALFOX_DELAY="${DALFOX_DELAY:-0}"     # milliseconds between requests
DALFOX_BLIND_URL="${DALFOX_BLIND_URL:-}"
DALFOX_EXTRA_ARGS="${DALFOX_EXTRA_ARGS:---skip-bav}"

# subjs pulls <script src> references off live hosts. Third-party CDN scripts
# are dropped by default: the JS list feeds an active nuclei scan, and hosts
# outside the target scope are not yours to scan.
SUBJS_CONC="${SUBJS_CONC:-10}"
SUBJS_ALLOW_THIRD_PARTY="${SUBJS_ALLOW_THIRD_PARTY:-false}"

# SecretFinder ships as a Python script, not a binary. Point at SecretFinder.py.
SECRETFINDER_PATH="${SECRETFINDER_PATH:-}"
SECRETFINDER_MAX="${SECRETFINDER_MAX:-500}"
THREADS="${THREADS:-50}"              # per-tool internal threads (httpx, nuclei)
RATE="${RATE:-30}"                    # requests/second cap - conservative by
                                      # default; raise with -R when the program
                                      # permits it
TIMEOUT="${TIMEOUT:-10}"              # per-request timeout, seconds
PARALLEL_JOBS="${PARALLEL_JOBS:-8}"   # xargs -P fan-out for per-domain work
KATANA_DEPTH="${KATANA_DEPTH:-3}"
KATANA_CONC="${KATANA_CONC:-10}"
SHODAN_LIMIT="${SHODAN_LIMIT:-1000}"
CURL_MAX_TIME="${CURL_MAX_TIME:-60}"
CDX_MAX_TIME="${CDX_MAX_TIME:-180}"

# Telegram notifications. Both variables must be set or notifications stay off.
# The bot token is a credential: keep it in your shell profile or a sourced env
# file, never in this script and never in a repository. It is passed to curl
# through a stdin config file so it does not appear in the process list, and it
# is never written to the log.
TELEGRAM_BOT_TOKEN="${TELEGRAM_BOT_TOKEN:-}"
TELEGRAM_CHAT_ID="${TELEGRAM_CHAT_ID:-}"
TELEGRAM_API_BASE="${TELEGRAM_API_BASE:-https://api.telegram.org}"
NOTIFY_MAX_LINES="${NOTIFY_MAX_LINES:-15}"
NOTIFY_ENABLED=false

# Bumped when the step numbering changes, so a resume cannot skip the wrong step.
SCRIPT_STATE_VERSION=4

# ----------------------------------------------------------------------
# Logging helpers
# ----------------------------------------------------------------------
LOG_FILE=""

_ts() { date +'%H:%M:%S'; }

log() {
    printf '\033[32m[+] %s %s\033[0m\n' "$(_ts)" "$*"
    if [[ -n "$LOG_FILE" ]]; then printf '[+] %s %s\n' "$(_ts)" "$*" >> "$LOG_FILE"; fi
    return 0
}

warn() {
    printf '\033[33m[!] %s %s\033[0m\n' "$(_ts)" "$*" >&2
    if [[ -n "$LOG_FILE" ]]; then printf '[!] %s %s\n' "$(_ts)" "$*" >> "$LOG_FILE"; fi
    return 0
}

err() {
    printf '\033[31m[-] %s %s\033[0m\n' "$(_ts)" "$*" >&2
    if [[ -n "$LOG_FILE" ]]; then printf '[-] %s %s\n' "$(_ts)" "$*" >> "$LOG_FILE"; fi
    return 0
}

has() { command -v "$1" >/dev/null 2>&1; }

count() {
    if [[ -f "$1" ]]; then wc -l < "$1" | tr -d ' '; else echo 0; fi
}

# ----------------------------------------------------------------------
# Telegram notifications
# ----------------------------------------------------------------------
html_escape() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'; }

# Sends one HTML-formatted message. The URL (which carries the bot token) is
# fed to curl via a stdin config file rather than argv, so the token is not
# visible in `ps`. Failures are swallowed: a broken webhook must never abort a
# scan that is already running.
tg_send() {
    if [[ "$NOTIFY_ENABLED" != true ]]; then return 0; fi

    local text="$1"
    if (( ${#text} > 3800 )); then
        text="${text:0:3800}"$'\n'"... (truncated)"
    fi

    printf 'url = "%s/bot%s/sendMessage"\n' "$TELEGRAM_API_BASE" "$TELEGRAM_BOT_TOKEN" \
      | curl -s -o /dev/null --max-time 20 --connect-timeout 10 -K - \
             --data-urlencode "chat_id=$TELEGRAM_CHAT_ID" \
             --data-urlencode "text=$text" \
             --data-urlencode "parse_mode=HTML" \
             --data-urlencode "disable_web_page_preview=true" \
        >/dev/null 2>&1 || true
    return 0
}

# Pushes findings that have not been sent before. Seen lines are recorded in
# .state/notified so a resumed run does not re-send what you already received.
notify_findings() {
    local title="$1" file="$2" pattern="${3:-}"

    if [[ "$NOTIFY_ENABLED" != true ]]; then return 0; fi
    if [[ ! -s "$file" ]]; then return 0; fi

    local matched="$TMP/notify_matched.$$"
    if [[ -n "$pattern" ]]; then
        grep -E "$pattern" "$file" 2>/dev/null > "$matched" || true
    else
        cp "$file" "$matched"
    fi
    if [[ ! -s "$matched" ]]; then return 0; fi

    local fresh="$TMP/notify_fresh.$$"
    : > "$fresh"
    : >> "$NOTIFIED_DB"
    local line
    while IFS= read -r line; do
        if [[ -z "$line" ]]; then continue; fi
        if ! grep -Fxq -- "$line" "$NOTIFIED_DB" 2>/dev/null; then
            printf '%s\n' "$line" >> "$fresh"
            printf '%s\n' "$line" >> "$NOTIFIED_DB"
        fi
    done < "$matched"

    if [[ ! -s "$fresh" ]]; then return 0; fi

    local total shown body
    total="$(count "$fresh")"
    shown="$(head -n "$NOTIFY_MAX_LINES" "$fresh" | html_escape)"
    body="<b>$(printf '%s' "$title" | html_escape)</b> - ${total} new"
    body+=$'\n'"<pre>${shown}</pre>"
    if (( total > NOTIFY_MAX_LINES )); then
        body+=$'\n'"... $((total - NOTIFY_MAX_LINES)) more in ${file}"
    fi

    tg_send "$body"
    log "  Telegram: sent $total new item(s) for '$title'"
}

usage() {
    cat <<'USAGE'
Usage: recon.sh [options]

  -u <domain>    Target domain (repeatable)
  -t <file>      File containing one target domain per line
  -g <orgs>      Comma-separated GitHub orgs for TruffleHog
  -o <dir>       Output directory (default: recon_<timestamp>)
  -c <n>         Parallel jobs for per-domain fan-out (default: 8)
  -R <n>         Requests/second rate limit (default: 30)
  -r             Resume: skip steps already marked complete in the output dir
  -n             Dry run: print the plan without executing anything
  -p             Passive only: no packets are sent to target infrastructure
  -h             Show this help

Environment overrides:
  NUCLEI_TEMPLATES_DIR, NUCLEI_XSS_TEMPLATES, NUCLEI_EXPOSURES, GF_PATTERNS,
  THREADS, RATE, TIMEOUT, PARALLEL_JOBS, KATANA_DEPTH, KATANA_CONC, SHODAN_LIMIT

JS pipeline:
  SUBJS_CONC               subjs concurrency (default 10)
  SUBJS_ALLOW_THIRD_PARTY  Keep off-scope CDN JS (default false)
  SECRETFINDER_PATH        Path to SecretFinder.py - unset means skip
  SECRETFINDER_MAX         Max JS files to scan (default 500)

Dalfox:
  DALFOX_WORKERS       Concurrent workers (default 30)
  DALFOX_DELAY         Milliseconds between requests (default 0)
  DALFOX_EXTRA_ARGS    Extra flags (default --skip-bav)
  DALFOX_BLIND_URL     Blind XSS callback. Unset by default - check the
                       program's policy before enabling it.

Telegram notifications (both required, otherwise notifications stay off):
  TELEGRAM_BOT_TOKEN   Bot token from @BotFather - treat as a secret
  TELEGRAM_CHAT_ID     Target chat id
  NOTIFY_MAX_LINES     Max finding lines per message (default 15)
USAGE
}

# ----------------------------------------------------------------------
# Argument parsing
# ----------------------------------------------------------------------
TARGETS=()
GITHUB_ORGS=""
OUTPUT_BASE=""
RESUME=false
DRY_RUN=false
PASSIVE=false

while getopts "u:t:g:o:c:R:rnph" opt; do
    case "$opt" in
        u) TARGETS+=("$OPTARG") ;;
        t)
            if [[ -f "$OPTARG" ]]; then
                while IFS= read -r line || [[ -n "$line" ]]; do
                    line="${line%$'\r'}"
                    line="${line#"${line%%[![:space:]]*}"}"
                    line="${line%"${line##*[![:space:]]}"}"
                    if [[ -z "$line" || "$line" == \#* ]]; then continue; fi
                    TARGETS+=("$line")
                done < "$OPTARG"
            else
                err "File $OPTARG not found."
                exit 1
            fi
            ;;
        g) GITHUB_ORGS="$OPTARG" ;;
        o) OUTPUT_BASE="$OPTARG" ;;
        c) PARALLEL_JOBS="$OPTARG" ;;
        R) RATE="$OPTARG" ;;
        r) RESUME=true ;;
        n) DRY_RUN=true ;;
        p) PASSIVE=true ;;
        h) usage; exit 0 ;;
        *) usage; exit 1 ;;
    esac
done

# Resume without -o: pick the newest recon_* directory in the CWD
if [[ "$RESUME" == true && -z "$OUTPUT_BASE" ]]; then
    OUTPUT_BASE="$(ls -1dt recon_*/ 2>/dev/null | head -n1 || true)"
    OUTPUT_BASE="${OUTPUT_BASE%/}"
    if [[ -n "$OUTPUT_BASE" ]]; then log "Resuming into $OUTPUT_BASE"; fi
fi

# Resume can recover the target list recorded by the previous run
if [[ ${#TARGETS[@]} -eq 0 && "$RESUME" == true && -n "$OUTPUT_BASE" && -f "$OUTPUT_BASE/.state/targets" ]]; then
    while IFS= read -r line; do
        if [[ -n "$line" ]]; then TARGETS+=("$line"); fi
    done < "$OUTPUT_BASE/.state/targets"
    log "Recovered ${#TARGETS[@]} target(s) from previous run"
fi

if [[ ${#TARGETS[@]} -eq 0 ]]; then
    err "No targets provided. Use -u or -t."
    usage
    exit 1
fi

# ----------------------------------------------------------------------
# Tool checks
# ----------------------------------------------------------------------
REQUIRED_TOOLS=(subfinder assetfinder katana httpx shodan uro nuclei trufflehog
                curl jq sed grep sort uniq tee awk xargs)
# jsecrets is optional: steps 17 (nuclei exposures) and 18 (SecretFinder)
# already cover JS secret extraction, so a missing jsecrets costs a third
# overlapping engine rather than a capability.
OPTIONAL_TOOLS=(gau waybackurls dnsx gf dalfox subjs jsecrets)

MISSING=()
for tool in "${REQUIRED_TOOLS[@]}"; do
    if ! has "$tool"; then MISSING+=("$tool"); fi
done
if [[ ${#MISSING[@]} -gt 0 ]]; then
    err "Missing required tools: ${MISSING[*]}"
    err "Install with your package manager, or: go install -v github.com/projectdiscovery/<tool>/v2/cmd/<tool>@latest"
    exit 1
fi

AVAILABLE_OPTIONAL=()
for tool in "${OPTIONAL_TOOLS[@]}"; do
    if has "$tool"; then AVAILABLE_OPTIONAL+=("$tool"); fi
done

# ----------------------------------------------------------------------
# Output layout
# ----------------------------------------------------------------------
OUTPUT_BASE="${OUTPUT_BASE:-recon_$(date +%Y%m%d_%H%M%S)}"
mkdir -p "$OUTPUT_BASE"
cd "$OUTPUT_BASE"

STATE_DIR=".state"
mkdir -p "$STATE_DIR"
printf '%s\n' "${TARGETS[@]}" > "$STATE_DIR/targets"
NOTIFIED_DB="$STATE_DIR/notified"

LOG_FILE="recon.log"
: >> "$LOG_FILE"

# Step numbering changed between script versions. Resuming a directory written
# by a different version would skip the wrong steps, so drop the stale markers.
PREV_STATE_VERSION=""
if [[ -f "$STATE_DIR/version" ]]; then
    PREV_STATE_VERSION="$(cat "$STATE_DIR/version" 2>/dev/null || true)"
fi
if [[ "$RESUME" == true && "$PREV_STATE_VERSION" != "$SCRIPT_STATE_VERSION" ]]; then
    if compgen -G "$STATE_DIR/[0-9][0-9].done" >/dev/null 2>&1; then
        warn "Output dir was written by a different script version (steps were renumbered)."
        warn "Discarding stale step markers - this run starts from step 1."
        rm -f "$STATE_DIR"/[0-9][0-9].done
    fi
fi
printf '%s\n' "$SCRIPT_STATE_VERSION" > "$STATE_DIR/version"

# A passive run completes only part of the pipeline - step 4, for instance,
# fetches archives but never crawls. Resuming that directory in active mode
# would treat those partial steps as finished, so the markers are discarded.
CURRENT_MODE=active
if [[ "$PASSIVE" == true ]]; then CURRENT_MODE=passive; fi
PREV_MODE=""
if [[ -f "$STATE_DIR/mode" ]]; then
    PREV_MODE="$(cat "$STATE_DIR/mode" 2>/dev/null || true)"
fi
if [[ "$RESUME" == true && -n "$PREV_MODE" && "$PREV_MODE" != "$CURRENT_MODE" ]]; then
    if compgen -G "$STATE_DIR/[0-9][0-9].done" >/dev/null 2>&1; then
        warn "Output dir was produced by a $PREV_MODE run, resuming as $CURRENT_MODE."
        warn "Discarding step markers - partial steps would otherwise be treated as complete."
        rm -f "$STATE_DIR"/[0-9][0-9].done
    fi
fi
printf '%s
' "$CURRENT_MODE" > "$STATE_DIR/mode"

# Notifications are opt-in and never fire during a dry run.
if [[ -n "$TELEGRAM_BOT_TOKEN" && -n "$TELEGRAM_CHAT_ID" && "$DRY_RUN" != true ]]; then
    NOTIFY_ENABLED=true
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/recon.XXXXXXXX")"
cleanup() {
    local rc=$?
    if [[ -n "${TMP:-}" && -d "$TMP" ]]; then rm -rf "$TMP"; fi
    return $rc
}
trap cleanup EXIT INT TERM

# Output files (names kept identical to the original script)
SUB_FILE="sub.txt"
LIVE_SUBS="sub-resolved.txt"
URLS_FILE="urls.txt"
JSF_FILE="jsf.txt"
JSOUT_FILE="jsecrets_output.txt"
IP_FILE="ip.txt"
IP_HTTPX_FILE="ip-httpx.txt"
HTTPX_FILE="httpx.txt"
IP_URO_FILE="IP-uro.txt"
IP_JS_FILE="IPjs.txt"
MAIN_URO_FILE="main-uro.txt"
XSS_NUKE="xss-nuke.txt"
TRUFFLEHOG_OUT="trufflehog.txt"
MAIN_JS="main-js.txt"
NUCLEI_JS_OUT="nuclei-js.txt"
MAJOR_HTTPX="MAJOR-HTTPX.txt"
ONE_LINER2="ONE-liner2.txt"
NUKE_MAIN="NUKE-MAIN.txt"
SUMMARY="SUMMARY.txt"
GF_DIR="gf"
DALFOX_OUT="dalfox.txt"
SUBJS_FILE="subjs.txt"
SECRETFINDER_OUT="secretfinder.txt"

# ----------------------------------------------------------------------
# Scope regexes - keep out-of-scope hosts out of the scan
# ----------------------------------------------------------------------
SCOPE_HOST_RE=""
SCOPE_URL_RE=""

build_scope_re() {
    local alt="" d esc
    for d in "${TARGETS[@]}"; do
        esc="${d//./\\.}"
        alt+="|$esc"
    done
    alt="${alt#|}"
    SCOPE_HOST_RE="(^|\.)($alt)\$"
    SCOPE_URL_RE="^[a-zA-Z][a-zA-Z0-9+.-]*://([^/@]*@)?([^/:?#]*\.)?($alt)([:/?#]|\$)"
}
build_scope_re

in_scope_hosts() { grep -Ei "$SCOPE_HOST_RE" || true; }
in_scope_urls()  { grep -Ei "$SCOPE_URL_RE"  || true; }

# ----------------------------------------------------------------------
# Step runner with resume support
# ----------------------------------------------------------------------
dry_note() {
    if [[ "$DRY_RUN" == true ]]; then
        printf '    [dry-run] %s\n' "$*"
        return 0
    fi
    return 1
}

run_step() {
    local num="$1" name="$2" fn="$3" kind="${4:-active}"
    local marker
    marker="$STATE_DIR/$(printf '%02d' "$num").done"

    # Active steps touch the target. Passive mode returns before they run and
    # deliberately writes no completion marker - the step was skipped, not done.
    if [[ "$PASSIVE" == true && "$kind" == "active" ]]; then
        log "Step $num: $name -- skipped (passive mode)"
        return 0
    fi

    if [[ "$RESUME" == true && -f "$marker" ]]; then
        log "Step $num: $name -- skipped (already complete)"
        return 0
    fi

    log "Step $num: $name"
    local start=$SECONDS
    if "$fn"; then
        if [[ "$DRY_RUN" != true ]]; then touch "$marker"; fi
        log "Step $num finished in $((SECONDS - start))s"
    else
        err "Step $num ($name) failed - continuing with remaining steps"
    fi
    return 0
}

# ----------------------------------------------------------------------
# Step 1: Subdomain enumeration (parallel across domains and sources)
# ----------------------------------------------------------------------
step_subs() {
    if dry_note "subfinder + assetfinder + crt.sh across ${#TARGETS[@]} domain(s), $PARALLEL_JOBS parallel jobs"; then
        return 0
    fi

    local wd="$TMP/subs"
    mkdir -p "$wd"

    printf '%s\n' "${TARGETS[@]}" | xargs -P "$PARALLEL_JOBS" -I{} bash -c '
        d="$1"; wd="$2"; maxt="$3"
        s=$(printf "%s" "$d" | tr -c "a-zA-Z0-9.-" "_")
        subfinder -d "$d" -silent    > "$wd/sf_$s.txt" 2>/dev/null || true
        assetfinder --subs-only "$d" > "$wd/af_$s.txt" 2>/dev/null || true
        curl -s --max-time "$maxt" --connect-timeout 15 --retry 2 --retry-delay 2 \
             "https://crt.sh/?q=%25.$d&output=json" \
          | jq -r ".[].name_value" 2>/dev/null \
          | tr -d "\r" \
          | sed "s/^\*\.//" > "$wd/crt_$s.txt" 2>/dev/null || true
    ' _ {} "$wd" "$CURL_MAX_TIME"

    # Normalise per line: strip CR, lowercase, trim surrounding whitespace,
    # drop a leading wildcard label and any trailing slash, then keep only
    # syntactically valid hostnames that fall inside the target scope.
    cat "$wd"/*.txt 2>/dev/null \
        | tr -d '\r' \
        | tr 'A-Z' 'a-z' \
        | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' \
              -e 's/^\*\.//' -e 's#/*$##' \
        | grep -E '^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$' \
        | in_scope_hosts \
        | sort -u > "$SUB_FILE" || true

    log "  Subdomains: $(count "$SUB_FILE") -> $SUB_FILE"
}

# ----------------------------------------------------------------------
# Step 2: DNS resolution (optional dnsx) - drops dead hosts before probing
# ----------------------------------------------------------------------
step_resolve() {
    if dry_note "dnsx resolve $SUB_FILE -> $LIVE_SUBS (skipped if dnsx absent)"; then return 0; fi

    if [[ ! -s "$SUB_FILE" ]]; then
        : > "$LIVE_SUBS"
        warn "  No subdomains to resolve"
        return 0
    fi

    if has dnsx; then
        dnsx -l "$SUB_FILE" -silent -t "$THREADS" -o "$LIVE_SUBS" >/dev/null 2>&1 || true
        if [[ ! -s "$LIVE_SUBS" ]]; then cp "$SUB_FILE" "$LIVE_SUBS"; fi
        log "  Resolved: $(count "$LIVE_SUBS") of $(count "$SUB_FILE")"
    else
        cp "$SUB_FILE" "$LIVE_SUBS"
        warn "  dnsx not installed - skipping resolution (install it for a large speedup)"
    fi
}

# ----------------------------------------------------------------------
# Step 3: Single httpx probe - the only host probe in the pipeline
# ----------------------------------------------------------------------
step_httpx() {
    if dry_note "httpx probe $LIVE_SUBS -> $HTTPX_FILE (threads=$THREADS rate=$RATE)"; then return 0; fi

    : > "$HTTPX_FILE"
    if [[ ! -s "$LIVE_SUBS" ]]; then
        warn "  Nothing to probe"
        return 0
    fi

    httpx -l "$LIVE_SUBS" -silent -threads "$THREADS" -rate-limit "$RATE" \
          -timeout "$TIMEOUT" -retries 1 -o "$HTTPX_FILE" >/dev/null 2>&1 || true
    log "  Live hosts: $(count "$HTTPX_FILE") -> $HTTPX_FILE"
}

# ----------------------------------------------------------------------
# Step 4: Crawl live hosts + collect historical URLs
# ----------------------------------------------------------------------
step_crawl() {
    if [[ "$PASSIVE" == true ]]; then
        if dry_note "archives only (gau/waybackurls/CDX) for ${#TARGETS[@]} domain(s) - no katana"; then return 0; fi
    else
        if dry_note "katana on live hosts + gau/waybackurls/CDX for ${#TARGETS[@]} domain(s)"; then return 0; fi
    fi

    local wd="$TMP/urls"
    mkdir -p "$wd"

    # Crawl only the hosts httpx confirmed alive, using the scheme it confirmed.
    if [[ "$PASSIVE" == true ]]; then
        : > "$wd/katana.txt"
        log "  Passive mode - skipping katana crawl, archives only"
    elif [[ -s "$HTTPX_FILE" ]]; then
        katana -list "$HTTPX_FILE" -silent -d "$KATANA_DEPTH" -c "$KATANA_CONC" \
               -p "$KATANA_CONC" -rate-limit "$RATE" -timeout "$TIMEOUT" \
               > "$wd/katana.txt" 2>/dev/null || true
        log "  Katana: $(count "$wd/katana.txt") URLs"
    else
        : > "$wd/katana.txt"
        warn "  No live hosts to crawl"
    fi

    # Historical URLs, one job per domain.
    printf '%s\n' "${TARGETS[@]}" | xargs -P "$PARALLEL_JOBS" -I{} bash -c '
        d="$1"; wd="$2"; maxt="$3"
        s=$(printf "%s" "$d" | tr -c "a-zA-Z0-9.-" "_")
        out="$wd/hist_$s.txt"
        : > "$out"
        if command -v gau >/dev/null 2>&1; then
            gau --subs --threads 5 "$d" >> "$out" 2>/dev/null || true
        fi
        if command -v waybackurls >/dev/null 2>&1; then
            printf "%s\n" "$d" | waybackurls >> "$out" 2>/dev/null || true
        fi
        if [ ! -s "$out" ]; then
            # No retry here: the CDX endpoint is slow, and a retried timeout
            # costs max-time again per attempt.
            curl -s --max-time "$maxt" --connect-timeout 15 \
              "http://web.archive.org/cdx/search/cdx?url=*.$d/*&output=text&fl=original&collapse=urlkey" \
              >> "$out" 2>/dev/null || true
        fi
    ' _ {} "$wd" "$CDX_MAX_TIME"

    cat "$wd"/*.txt 2>/dev/null | tr -d '\r' | in_scope_urls | sort -u > "$URLS_FILE" || true
    log "  URLs (in scope): $(count "$URLS_FILE") -> $URLS_FILE"
}

# ----------------------------------------------------------------------
# Step 5: subjs - script src references the crawler may have missed
# ----------------------------------------------------------------------
step_subjs() {
    if dry_note "subjs over $HTTPX_FILE -> $SUBJS_FILE"; then return 0; fi

    : > "$SUBJS_FILE"

    if ! has subjs; then
        warn "  subjs not installed - skipping (go install github.com/lc/subjs@latest)"
        return 0
    fi
    if [[ ! -s "$HTTPX_FILE" ]]; then
        warn "  No live hosts to inspect"
        return 0
    fi

    local raw="$TMP/subjs_raw.txt"
    subjs -i "$HTTPX_FILE" -c "$SUBJS_CONC" -t "$TIMEOUT" > "$raw" 2>/dev/null || true

    local found
    found="$(sort -u "$raw" 2>/dev/null | tee "$raw.uniq" | wc -l | tr -d ' ')"
    mv -f "$raw.uniq" "$raw" 2>/dev/null || true

    if [[ "$SUBJS_ALLOW_THIRD_PARTY" == true ]]; then
        cp "$raw" "$SUBJS_FILE"
        log "  subjs: $found found, third-party JS kept (SUBJS_ALLOW_THIRD_PARTY=true)"
    else
        # The JS list feeds an active nuclei scan later, so anything outside the
        # target scope is dropped rather than scanned.
        in_scope_urls < "$raw" > "$SUBJS_FILE" || true
        local kept
        kept="$(count "$SUBJS_FILE")"
        log "  subjs: $found found, $kept in scope, $((found - kept)) third-party dropped"
    fi
}

# ----------------------------------------------------------------------
# Step 6: Extract JS files (crawled URLs + subjs)
# ----------------------------------------------------------------------
step_extract_js() {
    if dry_note "extract .js/.mjs URLs from $URLS_FILE, merge $SUBJS_FILE -> $JSF_FILE"; then return 0; fi

    local from_urls="$TMP/js_from_urls.txt"
    grep -Ei '\.m?js([?#][^[:space:]]*)?$' "$URLS_FILE" 2>/dev/null | sort -u > "$from_urls" || true

    cat "$from_urls" "$SUBJS_FILE" 2>/dev/null | sort -u > "$JSF_FILE" || true
    log "  JS files: $(count "$JSF_FILE") -> $JSF_FILE ($(count "$from_urls") from URLs, $(count "$SUBJS_FILE") from subjs)"
}

# ----------------------------------------------------------------------
# Step 7: jsecrets over the JS list
# ----------------------------------------------------------------------
step_jsecrets() {
    if has jsecrets; then
        if dry_note "jsecrets < $JSF_FILE -> $JSOUT_FILE"; then return 0; fi
    else
        if dry_note "jsecrets NOT installed - step will be skipped"; then return 0; fi
    fi

    : > "$JSOUT_FILE"
    if ! has jsecrets; then
        warn "  jsecrets not installed - skipping (SecretFinder and nuclei exposures still cover JS)"
        return 0
    fi
    if [[ ! -s "$JSF_FILE" ]]; then
        warn "  No JS files to scan"
        return 0
    fi
    jsecrets < "$JSF_FILE" > "$JSOUT_FILE" 2>/dev/null || true
    log "  jsecrets output lines: $(count "$JSOUT_FILE") -> $JSOUT_FILE"
    notify_findings "jsecrets hits" "$JSOUT_FILE"
}

# ----------------------------------------------------------------------
# Step 8: Shodan IP enumeration (parallel per domain)
# ----------------------------------------------------------------------
step_shodan() {
    if dry_note "shodan search for ${#TARGETS[@]} domain(s), limit $SHODAN_LIMIT"; then return 0; fi

    local wd="$TMP/shodan"
    mkdir -p "$wd"

    printf '%s\n' "${TARGETS[@]}" | xargs -P "$PARALLEL_JOBS" -I{} bash -c '
        d="$1"; wd="$2"; lim="$3"
        s=$(printf "%s" "$d" | tr -c "a-zA-Z0-9.-" "_")
        query="ssl:\"$d\" 200"
        shodan search "$query" --fields ip_str --limit "$lim" 2>/dev/null \
          | grep -E "^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$" > "$wd/ip_$s.txt" || true
    ' _ {} "$wd" "$SHODAN_LIMIT"

    cat "$wd"/*.txt 2>/dev/null | sort -u > "$IP_FILE" || true
    log "  IPs: $(count "$IP_FILE") -> $IP_FILE"
}

# ----------------------------------------------------------------------
# Step 9: Probe IPs, then build MAJOR-HTTPX without re-probing live hosts
# ----------------------------------------------------------------------
step_ip_probe() {
    if dry_note "httpx probe $IP_FILE, merge with $HTTPX_FILE -> $MAJOR_HTTPX"; then return 0; fi

    : > "$IP_HTTPX_FILE"
    if [[ -s "$IP_FILE" ]]; then
        httpx -l "$IP_FILE" -silent -threads "$THREADS" -rate-limit "$RATE" \
              -timeout "$TIMEOUT" -retries 1 -o "$IP_HTTPX_FILE" >/dev/null 2>&1 || true
    fi

    cat "$HTTPX_FILE" "$IP_HTTPX_FILE" 2>/dev/null | sort -u > "$MAJOR_HTTPX" || true
    log "  Live IP endpoints: $(count "$IP_HTTPX_FILE")"
    log "  MAJOR-HTTPX: $(count "$MAJOR_HTTPX") -> $MAJOR_HTTPX"
}

# ----------------------------------------------------------------------
# Step 10: Crawl live IP endpoints
# ----------------------------------------------------------------------
step_crawl_ips() {
    if dry_note "katana on $IP_HTTPX_FILE -> $IP_URO_FILE / $IP_JS_FILE"; then return 0; fi

    : > "$IP_URO_FILE"
    : > "$IP_JS_FILE"

    if [[ ! -s "$IP_HTTPX_FILE" ]]; then
        warn "  No live IP endpoints to crawl"
        return 0
    fi

    local raw="$TMP/ip_katana.txt"
    katana -list "$IP_HTTPX_FILE" -silent -d "$KATANA_DEPTH" -c "$KATANA_CONC" \
           -p "$KATANA_CONC" -rate-limit "$RATE" -timeout "$TIMEOUT" \
           > "$raw" 2>/dev/null || true

    if [[ -s "$raw" ]]; then
        uro < "$raw" > "$IP_URO_FILE" 2>/dev/null || cp "$raw" "$IP_URO_FILE"
        grep -Ei '\.m?js([?#][^[:space:]]*)?$' "$IP_URO_FILE" 2>/dev/null | sort -u > "$IP_JS_FILE" || true
    fi

    log "  IP endpoints: $(count "$IP_URO_FILE") -> $IP_URO_FILE"
    log "  IP JS files:  $(count "$IP_JS_FILE") -> $IP_JS_FILE"
}

# ----------------------------------------------------------------------
# Step 11: Merge all URLs and deduplicate with uro
# ----------------------------------------------------------------------
step_merge_urls() {
    if dry_note "uro over $IP_URO_FILE + $URLS_FILE -> $MAIN_URO_FILE"; then return 0; fi

    local merged="$TMP/merged_urls.txt"
    cat "$IP_URO_FILE" "$URLS_FILE" 2>/dev/null | sort -u > "$merged" || true

    if [[ -s "$merged" ]]; then
        uro < "$merged" > "$MAIN_URO_FILE" 2>/dev/null || cp "$merged" "$MAIN_URO_FILE"
    else
        : > "$MAIN_URO_FILE"
    fi
    log "  Main URL list: $(count "$MAIN_URO_FILE") -> $MAIN_URO_FILE"
}

# ----------------------------------------------------------------------
# Step 12: gf pattern tagging - narrows the fuzzing surface
# ----------------------------------------------------------------------
step_gf() {
    if dry_note "gf patterns [$GF_PATTERNS] over $MAIN_URO_FILE -> $GF_DIR/"; then return 0; fi

    mkdir -p "$GF_DIR"

    if ! has gf; then
        warn "  gf not installed - skipping (XSS step will use the full URL list)"
        return 0
    fi
    if [[ ! -s "$MAIN_URO_FILE" ]]; then
        warn "  No URLs to tag"
        return 0
    fi

    local pattern n
    for pattern in $GF_PATTERNS; do
        gf "$pattern" < "$MAIN_URO_FILE" 2>/dev/null | sort -u > "$GF_DIR/$pattern.txt" || true
        n="$(count "$GF_DIR/$pattern.txt")"
        if [[ "$n" -gt 0 ]]; then
            log "  gf $pattern: $n -> $GF_DIR/$pattern.txt"
        else
            rm -f "$GF_DIR/$pattern.txt"
        fi
    done
    return 0
}

# ----------------------------------------------------------------------
# Step 13: Nuclei DAST XSS fuzzing
# ----------------------------------------------------------------------
step_nuclei_xss() {
    if dry_note "nuclei -dast -t $NUCLEI_XSS_TEMPLATES over gf/xss.txt (or $MAIN_URO_FILE) -> $XSS_NUKE"; then
        return 0
    fi

    : > "$XSS_NUKE"
    if [[ ! -d "$NUCLEI_XSS_TEMPLATES" ]]; then
        warn "  XSS template dir not found: $NUCLEI_XSS_TEMPLATES (set NUCLEI_XSS_TEMPLATES) - skipping"
        return 0
    fi

    # Prefer the gf-tagged candidates: far fewer requests, better hit rate.
    local xss_input="$MAIN_URO_FILE"
    if [[ -s "$GF_DIR/xss.txt" ]]; then
        xss_input="$GF_DIR/xss.txt"
    fi

    if [[ ! -s "$xss_input" ]]; then
        warn "  No URLs to fuzz"
        return 0
    fi
    log "  Fuzzing $(count "$xss_input") URLs from $xss_input"

    nuclei -l "$xss_input" -dast -t "$NUCLEI_XSS_TEMPLATES" \
           -c "$THREADS" -rate-limit "$RATE" -timeout "$TIMEOUT" \
           -o "$XSS_NUKE" -silent >/dev/null 2>&1 || true
    log "  XSS findings: $(count "$XSS_NUKE") -> $XSS_NUKE"
    notify_findings "XSS (critical/high)" "$XSS_NUKE" '\[(critical|high)\]'
}

# ----------------------------------------------------------------------
# Step 14: Dalfox XSS scan - second engine over the same candidate list
# ----------------------------------------------------------------------
step_dalfox() {
    if dry_note "dalfox file gf/xss.txt (or $MAIN_URO_FILE) -> $DALFOX_OUT"; then return 0; fi

    : > "$DALFOX_OUT"

    if ! has dalfox; then
        warn "  dalfox not installed - skipping (go install github.com/hahwul/dalfox/v2@latest)"
        return 0
    fi

    local xss_input="$MAIN_URO_FILE"
    if [[ -s "$GF_DIR/xss.txt" ]]; then
        xss_input="$GF_DIR/xss.txt"
    fi
    if [[ ! -s "$xss_input" ]]; then
        warn "  No URLs to scan"
        return 0
    fi

    local -a blind_arg=()
    if [[ -n "$DALFOX_BLIND_URL" ]]; then
        blind_arg=(-b "$DALFOX_BLIND_URL")
        log "  Blind XSS callback enabled"
    fi

    # DALFOX_EXTRA_ARGS is intentionally unquoted: it carries multiple flags.
    log "  Scanning $(count "$xss_input") URLs from $xss_input"
    dalfox file "$xss_input" --silence --no-color \
           --worker "$DALFOX_WORKERS" --delay "$DALFOX_DELAY" \
           $DALFOX_EXTRA_ARGS "${blind_arg[@]}" \
           -o "$DALFOX_OUT" >/dev/null 2>&1 || true

    log "  Dalfox findings: $(count "$DALFOX_OUT") -> $DALFOX_OUT"
    notify_findings "Dalfox XSS (PoC)" "$DALFOX_OUT" '\[POC\]'
}

# ----------------------------------------------------------------------
# Step 15: TruffleHog against GitHub orgs
# ----------------------------------------------------------------------
step_trufflehog() {
    if [[ -z "$GITHUB_ORGS" ]]; then
        log "  No -g provided - skipping TruffleHog"
        return 0
    fi
    if dry_note "trufflehog github --org=<each of: $GITHUB_ORGS> -> $TRUFFLEHOG_OUT"; then return 0; fi

    : > "$TRUFFLEHOG_OUT"
    local wd="$TMP/th"
    mkdir -p "$wd"

    printf '%s\n' "$GITHUB_ORGS" | tr ',' '\n' | sed '/^[[:space:]]*$/d' \
      | xargs -P "$PARALLEL_JOBS" -I{} bash -c '
            o="$1"; wd="$2"
            s=$(printf "%s" "$o" | tr -c "a-zA-Z0-9.-" "_")
            trufflehog github --org="$o" --include-members > "$wd/th_$s.txt" 2>/dev/null || true
        ' _ {} "$wd"

    cat "$wd"/*.txt 2>/dev/null > "$TRUFFLEHOG_OUT" || true
    log "  TruffleHog output lines: $(count "$TRUFFLEHOG_OUT") -> $TRUFFLEHOG_OUT"
    # Match only genuinely verified results - "Unverified" must not slip through.
    notify_findings "TruffleHog verified secrets" "$TRUFFLEHOG_OUT" \
        '([Ff]ound verified result|"?[Vv]erified"?[[:space:]]*[:=][[:space:]]*true)'
}

# ----------------------------------------------------------------------
# Step 16: Combine JS lists
# ----------------------------------------------------------------------
step_combine_js() {
    if dry_note "merge $JSF_FILE + $IP_JS_FILE -> $MAIN_JS"; then return 0; fi

    cat "$JSF_FILE" "$IP_JS_FILE" 2>/dev/null | sort -u > "$MAIN_JS" || true
    log "  Main JS list: $(count "$MAIN_JS") -> $MAIN_JS"
}

# ----------------------------------------------------------------------
# Step 17: Nuclei exposure templates over JS files
# ----------------------------------------------------------------------
step_nuclei_js() {
    if dry_note "nuclei -t $NUCLEI_EXPOSURES -l $MAIN_JS -> $NUCLEI_JS_OUT"; then return 0; fi

    : > "$NUCLEI_JS_OUT"
    if [[ ! -d "$NUCLEI_EXPOSURES" ]]; then
        warn "  Exposures template dir not found: $NUCLEI_EXPOSURES (set NUCLEI_EXPOSURES) - skipping"
        return 0
    fi
    if [[ ! -s "$MAIN_JS" ]]; then
        warn "  No JS files to scan"
        return 0
    fi

    nuclei -l "$MAIN_JS" -t "$NUCLEI_EXPOSURES" -c "$THREADS" -rate-limit "$RATE" \
           -timeout "$TIMEOUT" -o "$NUCLEI_JS_OUT" -silent >/dev/null 2>&1 || true
    log "  Exposure findings: $(count "$NUCLEI_JS_OUT") -> $NUCLEI_JS_OUT"
    notify_findings "JS exposures (critical/high)" "$NUCLEI_JS_OUT" '\[(critical|high)\]'
}

# ----------------------------------------------------------------------
# Step 18: SecretFinder over the JS list
# ----------------------------------------------------------------------
step_secretfinder() {
    if dry_note "SecretFinder over up to $SECRETFINDER_MAX JS files -> $SECRETFINDER_OUT"; then return 0; fi

    : > "$SECRETFINDER_OUT"

    if [[ -z "$SECRETFINDER_PATH" ]]; then
        warn "  SECRETFINDER_PATH not set - skipping (point it at SecretFinder.py)"
        return 0
    fi
    if [[ ! -f "$SECRETFINDER_PATH" ]]; then
        warn "  SecretFinder not found at $SECRETFINDER_PATH - skipping"
        return 0
    fi
    if ! has python3; then
        warn "  python3 not installed - skipping SecretFinder"
        return 0
    fi
    if [[ ! -s "$MAIN_JS" ]]; then
        warn "  No JS files to scan"
        return 0
    fi

    # SecretFinder takes one URL per invocation, so the list is capped to keep
    # runtime predictable on large scopes.
    local total capped list="$TMP/sf_input.txt"
    total="$(count "$MAIN_JS")"
    head -n "$SECRETFINDER_MAX" "$MAIN_JS" > "$list"
    capped="$(count "$list")"
    if (( total > capped )); then
        warn "  Capped at $capped of $total JS files (raise SECRETFINDER_MAX to scan more)"
    fi

    local wd="$TMP/sf"
    mkdir -p "$wd"

    log "  Scanning $capped JS files with $PARALLEL_JOBS parallel jobs"
    xargs -P "$PARALLEL_JOBS" -I{} bash -c '
        u="$1"; wd="$2"; sf="$3"
        s=$(printf "%s" "$u" | tr -c "a-zA-Z0-9.-" "_" | cut -c1-120)
        python3 "$sf" -i "$u" -o cli 2>/dev/null \
          | sed -e "s/\x1b\[[0-9;]*m//g" \
          | grep -vE "^[[:space:]]*$" \
          | grep -viE "^\[[[:space:]]*\+[[:space:]]*\][[:space:]]*URL" \
          | awk -v u="$u" "{print u \" :: \" \$0}" > "$wd/sf_$s.txt" 2>/dev/null || true
    ' _ {} "$wd" "$SECRETFINDER_PATH" < "$list"

    cat "$wd"/*.txt 2>/dev/null | sort -u > "$SECRETFINDER_OUT" || true
    log "  SecretFinder hits: $(count "$SECRETFINDER_OUT") -> $SECRETFINDER_OUT"
    notify_findings "SecretFinder hits" "$SECRETFINDER_OUT"
}

# ----------------------------------------------------------------------
# Step 19: Sensitive file / backup discovery
# ----------------------------------------------------------------------
SENSITIVE_PATHS=(
    '/.env' '/.env.production' '/.env.local' '/.env.dev' '/.env.staging' '/.env.test'
    '/config.json' '/config.js' '/app/config.json' '/settings.json'
    '/application.properties' '/appsettings.json'
    '/web.config' '/web.config.bak' '/web.config.backup'
    '/php.ini' '/php.ini.default' '/.user.ini' '/.htaccess' '/.htpasswd'
    '/wp-config.php' '/wp-config.php.bak' '/wp-config-sample.php' '/wp-config.bak'
    '/composer.json' '/composer.lock' '/composer.backup'
    '/package.json' '/package-lock.json' '/package.backup'
    '/pom.xml' '/build.gradle'
    '/credentials.json' '/secrets.json' '/firebase.json' '/google-services.json'
    '/api_keys.json' '/database.json'
    '/docker-compose.yml' '/docker-compose.override.yml' '/Dockerfile'
    '/.git/config' '/.git/HEAD' '/.git/index' '/.svn/entries' '/.svn/wc.db'
    '/backup.sql' '/dump.sql' '/db.sql' '/database.sql' '/data.sql'
    '/backup.zip' '/backup.tar.gz' '/backup.tar.bz2'
    '/site.zip' '/site.tar.gz' '/sql.zip' '/db.zip'
    '/backup.old' '/config.old' '/settings.bak' '/application.bak'
)

step_sensitive_files() {
    if dry_note "probe ${#SENSITIVE_PATHS[@]} paths x $(count "$MAJOR_HTTPX") hosts -> $ONE_LINER2"; then
        return 0
    fi

    : > "$ONE_LINER2"
    if [[ ! -s "$MAJOR_HTTPX" ]]; then
        warn "  No hosts to probe"
        return 0
    fi

    local list="$TMP/sensitive_urls.txt"
    : > "$list"
    while IFS= read -r host; do
        if [[ -z "$host" ]]; then continue; fi
        host="${host%/}"
        for path in "${SENSITIVE_PATHS[@]}"; do
            printf '%s%s\n' "$host" "$path"
        done
    done < "$MAJOR_HTTPX" > "$list"

    log "  Probing $(count "$list") candidate URLs"
    # -mc drops the 404 noise: only interesting status codes are recorded.
    httpx -l "$list" -sc -title -cl -fr -mc 200,201,204,301,302,401,403,500 \
          -threads "$THREADS" -rate-limit "$RATE" -timeout "$TIMEOUT" \
          -o "$ONE_LINER2" -silent >/dev/null 2>&1 || true
    log "  Interesting responses: $(count "$ONE_LINER2") -> $ONE_LINER2"
}

# ----------------------------------------------------------------------
# Step 20: Nuclei full scan over MAJOR-HTTPX
# ----------------------------------------------------------------------
step_nuclei_main() {
    if dry_note "nuclei -s critical,high,medium -l $MAJOR_HTTPX -> $NUKE_MAIN"; then return 0; fi

    : > "$NUKE_MAIN"
    if [[ ! -s "$MAJOR_HTTPX" ]]; then
        warn "  No hosts to scan"
        return 0
    fi

    local -a tmpl_arg=()
    if [[ -d "$NUCLEI_TEMPLATES_DIR" ]]; then
        tmpl_arg=(-t "$NUCLEI_TEMPLATES_DIR")
    else
        warn "  Template dir not found: $NUCLEI_TEMPLATES_DIR - using nuclei's own default"
    fi

    nuclei -l "$MAJOR_HTTPX" "${tmpl_arg[@]}" -s critical,high,medium -c "$THREADS" \
           -rate-limit "$RATE" -timeout "$TIMEOUT" -o "$NUKE_MAIN" -silent >/dev/null 2>&1 || true
    log "  Nuclei findings: $(count "$NUKE_MAIN") -> $NUKE_MAIN"
    notify_findings "Nuclei main scan (critical/high)" "$NUKE_MAIN" '\[(critical|high)\]'
}

# ----------------------------------------------------------------------
# Step 21: Summary report
# ----------------------------------------------------------------------
step_summary() {
    if dry_note "write $SUMMARY"; then return 0; fi

    local elapsed=$((SECONDS - RUN_START))
    {
        printf 'Recon Summary\n'
        printf '=============\n'
        printf 'Targets    : %s\n' "${TARGETS[*]}"
        printf 'Output dir : %s\n' "$PWD"
        printf 'Finished   : %s\n' "$(date +'%Y-%m-%d %H:%M:%S')"
        printf 'Elapsed    : %dm %ds\n\n' $((elapsed / 60)) $((elapsed % 60))

        printf 'Asset counts\n------------\n'
        printf '  %-22s %s\n' 'subdomains'         "$(count "$SUB_FILE")"
        printf '  %-22s %s\n' 'resolved'           "$(count "$LIVE_SUBS")"
        printf '  %-22s %s\n' 'live hosts'         "$(count "$HTTPX_FILE")"
        printf '  %-22s %s\n' 'shodan IPs'         "$(count "$IP_FILE")"
        printf '  %-22s %s\n' 'live IP endpoints'  "$(count "$IP_HTTPX_FILE")"
        printf '  %-22s %s\n' 'MAJOR-HTTPX'        "$(count "$MAJOR_HTTPX")"
        printf '  %-22s %s\n' 'URLs collected'     "$(count "$URLS_FILE")"
        printf '  %-22s %s\n' 'URLs after uro'     "$(count "$MAIN_URO_FILE")"
        printf '  %-22s %s\n' 'JS files'           "$(count "$MAIN_JS")"
        printf '  %-22s %s\n' 'JS from subjs'      "$(count "$SUBJS_FILE")"
        printf '\n'

        if compgen -G "$GF_DIR/*.txt" >/dev/null 2>&1; then
            printf 'gf pattern matches\n------------------\n'
            for f in "$GF_DIR"/*.txt; do
                printf '  %-22s %s\n' "$(basename "$f" .txt)" "$(count "$f")"
            done
            printf '\n'
        fi

        printf 'Findings\n--------\n'
        printf '  %-22s %s\n' 'jsecrets'           "$(count "$JSOUT_FILE")"
        printf '  %-22s %s\n' 'SecretFinder'       "$(count "$SECRETFINDER_OUT")"
        printf '  %-22s %s\n' 'nuclei XSS (dast)'  "$(count "$XSS_NUKE")"
        printf '  %-22s %s\n' 'dalfox XSS'         "$(count "$DALFOX_OUT")"
        printf '  %-22s %s\n' 'nuclei JS exposure' "$(count "$NUCLEI_JS_OUT")"
        printf '  %-22s %s\n' 'sensitive files'    "$(count "$ONE_LINER2")"
        printf '  %-22s %s\n' 'trufflehog lines'   "$(count "$TRUFFLEHOG_OUT")"
        printf '  %-22s %s\n' 'nuclei main'        "$(count "$NUKE_MAIN")"
        printf '\n'

        if [[ -s "$NUKE_MAIN" ]]; then
            printf 'Nuclei severity breakdown\n-------------------------\n'
            grep -oE '\[(critical|high|medium|low|info)\]' "$NUKE_MAIN" 2>/dev/null \
                | sort | uniq -c | sort -rn | sed 's/^/  /' || true
            printf '\n'
            printf 'Top critical/high hits\n----------------------\n'
            grep -E '\[(critical|high)\]' "$NUKE_MAIN" 2>/dev/null | head -n 20 | sed 's/^/  /' || true
        fi
    } > "$SUMMARY"

    cat "$SUMMARY"

    if [[ "$NOTIFY_ENABLED" == true ]]; then
        local card
        card="<b>Recon finished</b>"
        card+=$'\n'"<b>Targets:</b> $(printf '%s' "${TARGETS[*]}" | html_escape)"
        card+=$'\n'"<b>Elapsed:</b> $((elapsed / 60))m $((elapsed % 60))s"
        card+=$'\n'"<pre>$(sed -n '/^Asset counts$/,$p' "$SUMMARY" | html_escape)</pre>"
        tg_send "$card"
        log "  Telegram: summary sent"
    fi
}

# ----------------------------------------------------------------------
# Run
# ----------------------------------------------------------------------
RUN_START=$SECONDS

log "Targets: ${TARGETS[*]}"
if [[ -n "$GITHUB_ORGS" ]]; then log "GitHub orgs: $GITHUB_ORGS"; fi
if [[ ${#AVAILABLE_OPTIONAL[@]} -gt 0 ]]; then
    log "Optional tools in use: ${AVAILABLE_OPTIONAL[*]}"
else
    warn "No optional tools found (gau, waybackurls, dnsx) - falling back to curl/CDX"
fi
log "Output dir: $PWD | jobs=$PARALLEL_JOBS threads=$THREADS rate=$RATE"
log "Nuclei templates: $NUCLEI_TEMPLATES_DIR"
if [[ "$NOTIFY_ENABLED" == true ]]; then
    log "Telegram notifications: on (chat $TELEGRAM_CHAT_ID)"
elif [[ "$DRY_RUN" == true ]]; then
    log "Telegram notifications: suppressed (dry run)"
else
    warn "Telegram notifications: off (set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID)"
fi
if [[ "$DRY_RUN" == true ]]; then warn "DRY RUN - no requests will be sent"; fi
if [[ "$PASSIVE" == true ]]; then
    warn "PASSIVE MODE - third-party sources only, nothing is sent to target infrastructure"
fi
if [[ "$RESUME" == true ]]; then log "Resume mode enabled"; fi

run_step  1 "Subdomain enumeration"      step_subs        passive
run_step  2 "DNS resolution"             step_resolve     active
run_step  3 "HTTP probing"               step_httpx       active
run_step  4 "Crawling and archive URLs"  step_crawl       passive
run_step  5 "subjs JS discovery"         step_subjs       active
run_step  6 "Extracting JS files"        step_extract_js  passive
run_step  7 "jsecrets scan"              step_jsecrets    active
run_step  8 "Shodan IP enumeration"      step_shodan      passive
run_step  9 "IP probing / MAJOR-HTTPX"   step_ip_probe    active
run_step 10 "Crawling IP endpoints"      step_crawl_ips   active
run_step 11 "Merging and deduplicating"  step_merge_urls  passive
run_step 12 "gf pattern tagging"         step_gf          passive
run_step 13 "Nuclei XSS fuzzing"         step_nuclei_xss  active
run_step 14 "Dalfox XSS scan"            step_dalfox      active
run_step 15 "TruffleHog GitHub scan"     step_trufflehog  passive
run_step 16 "Combining JS lists"         step_combine_js  passive
run_step 17 "Nuclei JS exposures"        step_nuclei_js   active
run_step 18 "SecretFinder scan"          step_secretfinder    active
run_step 19 "Sensitive file discovery"   step_sensitive_files active
run_step 20 "Nuclei main scan"           step_nuclei_main active
run_step 21 "Summary report"             step_summary     passive
log "Recon complete. Output: $PWD"
