#!/usr/bin/env bash
# Semgrep OWASP Top 10 scan across every local excubatio repository.
#
# Syncs all repositories under the projects directory first (npm run
# git:sync-all), then scans each non-archived excubatio repository —
# m11s excluded, it is the work repository — with the Semgrep OWASP
# Top 10 ruleset (p/owasp-top-ten), and writes one aggregated JSON
# report for the OpenCode Scanner agent to triage.
#
# The repository list comes from `gh repo list excubatio` when gh is
# authenticated (GH_TOKEN from the scheduled runner works); without
# gh, every local repository whose origin remote points at
# github.com/excubatio/ is scanned instead, and the report notes that
# archived status could not be checked.
#
# Usage:
#   npm run security:semgrep-scan
#   bash security-scripts/semgrep-scan-all.sh [projects_dir] [--output <file>]
#
# Output: $HOME/.local/state/scanner/semgrep-findings.json by default
# (override with --output or SEMGREP_SCAN_OUTPUT). Findings are data:
# exit 0 whenever the scan ran, 1 only when it could not run at all
# (semgrep or the ruleset unavailable, or no repository scanned
# successfully). Per-repository scan failures are recorded in the
# report, not fatal.

set -euo pipefail

# Colors for output, matching git-scripts/sync-all.sh.
readonly RED='\033[0;31m'
readonly GREEN='\033[1;32m'
readonly YELLOW='\033[1;33m'
readonly BLUE='\033[0;34m'
readonly NC='\033[0m' # No Color

log_info() { echo -e "${BLUE}[INFO]${NC} $*" >&2; }
log_success() { echo -e "${GREEN}[SUCCESS]${NC} $*" >&2; }
log_warning() { echo -e "${YELLOW}[WARNING]${NC} $*" >&2; }
log_error() { echo -e "${RED}[ERROR]${NC} $*" >&2; }

# --- Arguments and configuration ------------------------------------------

projects_dir="${PROJECTS_DIR:-$HOME/Projects}"
output="${SEMGREP_SCAN_OUTPUT:-$HOME/.local/state/scanner/semgrep-findings.json}"
per_repo_timeout="${SEMGREP_SCAN_TIMEOUT:-600}"

while [[ $# -gt 0 ]]; do
    case "$1" in
    --output)
        [[ $# -ge 2 ]] || {
            log_error "--output needs a file argument."
            exit 1
        }
        output="$2"
        shift 2
        ;;
    --output=*)
        output="${1#*=}"
        shift
        ;;
    *)
        projects_dir="$1"
        shift
        ;;
    esac
done

# --- Dependencies ----------------------------------------------------------

for cmd in git jq npm semgrep; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        log_error "$cmd is required but not installed."
        exit 1
    fi
done

if [[ ! -d "$projects_dir" ]]; then
    log_error "Projects directory not found: $projects_dir"
    exit 1
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/.." && pwd)"

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

# One probe scan over an empty directory loads (or reuses the cached)
# ruleset up front, so a registry outage fails fast instead of after
# the full sync.
mkdir "$tmp_dir/probe"
if ! timeout 120 semgrep scan --config p/owasp-top-ten --json --quiet \
    --metrics off "$tmp_dir/probe" >/dev/null 2>&1; then
    log_error "The p/owasp-top-ten ruleset is unavailable (registry unreachable or pack missing); not scanning."
    exit 1
fi

# --- Sync ------------------------------------------------------------------

log_info "Syncing repositories under $projects_dir (npm run git:sync-all)..."
sync_status="ok"
sync_error=""
sync_output="$(cd "$repo_root" && PROJECTS_DIR="$projects_dir" \
    npm run --silent git:sync-all </dev/null 2>&1)" || {
    sync_status="failed"
    sync_error="$(printf '%s\n' "$sync_output" | tail -n 5)"
    log_warning "git:sync-all reported failures; scanning current on-disk state."
}

# --- Scope -----------------------------------------------------------------

scope_source="gh"
mapfile -t scope_repos < <(
    gh repo list excubatio --limit 200 --json name,isArchived \
        --jq '.[] | select(.isArchived | not) | .name' 2>/dev/null |
        grep -vxF m11s || true
)
if [[ ${#scope_repos[@]} -eq 0 ]]; then
    scope_source="remote-url"
    log_warning "gh repo list failed; scanning local repositories with excubatio remotes (archived status unchecked)."
    mapfile -t scope_repos < <(
        find "$projects_dir" -name .git -type d -prune 2>/dev/null |
            while IFS= read -r git_dir; do
                repo_path="$(dirname "$git_dir")"
                url="$(git -C "$repo_path" remote get-url origin 2>/dev/null || true)"
                case "$url" in
                *github.com[:/]excubatio/*) basename "$repo_path" ;;
                esac
            done | grep -vxF m11s | sort -u
    )
fi
if [[ ${#scope_repos[@]} -eq 0 ]]; then
    log_error "No excubatio repositories found to scan."
    exit 1
fi

# git:sync-all touches out-of-scope repositories too (the work repo,
# local-only projects); a failure there must not read as a scan
# problem. When it reports failures, re-verify every in-scope clone
# can still reach origin — only a scope failure is real.
sync_ignored="false"
if [[ "$sync_status" == "failed" ]]; then
    scope_fetch_failures=0
    for name in "${scope_repos[@]}"; do
        repo_path="$projects_dir/$name"
        [[ -d "$repo_path/.git" ]] || continue
        if ! git -C "$repo_path" fetch origin --prune >/dev/null 2>&1; then
            scope_fetch_failures=$((scope_fetch_failures + 1))
            log_warning "Could not fetch origin for in-scope repository $name."
        fi
    done
    if ((scope_fetch_failures == 0)); then
        sync_status="ok"
        sync_ignored="true"
        sync_error=""
        log_warning "git:sync-all failures were all out of scope; ignoring them."
    fi
fi

# --- Scan ------------------------------------------------------------------

log_info "Scanning ${#scope_repos[@]} repositories with p/owasp-top-ten..."
scanned=0
scan_failures=0
missing_clones=()
: >"$tmp_dir/repos.ndjson"
for name in "${scope_repos[@]}"; do
    repo_path="$projects_dir/$name"
    if [[ ! -d "$repo_path/.git" ]]; then
        missing_clones+=("$name")
        log_warning "No local clone for $name; skipping."
        continue
    fi
    head_sha="$(git -C "$repo_path" rev-parse HEAD 2>/dev/null || echo unknown)"
    branch="$(git -C "$repo_path" branch --show-current 2>/dev/null || echo unknown)"

    scan_error="null"
    if timeout --kill-after=10s "$per_repo_timeout" \
        semgrep scan --config p/owasp-top-ten --json --quiet --metrics off \
        "$repo_path" >"$tmp_dir/scan.json" 2>"$tmp_dir/scan.err"; then
        scanned=$((scanned + 1))
    else
        rc=$?
        scan_error="$(tail -c 400 "$tmp_dir/scan.err" 2>/dev/null | jq -R -s .)"
        scan_failures=$((scan_failures + 1))
        log_warning "Semgrep failed on $name (status $rc); recorded in the report."
    fi

    # The scan output is spliced in through --rawfile rather than argv,
    # so a repository with thousands of findings cannot overflow the
    # argument limit; a failed or unparseable scan degrades to empty
    # result and error arrays instead of aborting the run.
    jq -nc --arg name "$name" --arg path "$repo_path" \
        --arg head "$head_sha" --arg branch "$branch" \
        --argjson scanError "$scan_error" \
        --rawfile raw "$tmp_dir/scan.json" \
        '{
            name: $name,
            path: $path,
            head: $head,
            branch: $branch,
            results: (try ($raw | fromjson | .results // []) catch []),
            semgrepErrors: (try ($raw | fromjson | .errors // []) catch []),
            scanError: $scanError
        } | .resultCount = (.results | length)' >>"$tmp_dir/repos.ndjson"
done

# --- Report ----------------------------------------------------------------

mkdir -p "$(dirname "$output")"
scan_date="$(TZ='America/New_York' date '+%F')"
generated_at="$(date -u '+%FT%TZ')"

sync_error_json="null"
if [[ -n "$sync_error" ]]; then
    sync_error_json="$(printf '%s' "$sync_error" | jq -R -s .)"
fi

jq -n \
    --arg scanDate "$scan_date" \
    --arg generatedAt "$generated_at" \
    --arg config "p/owasp-top-ten" \
    --arg scopeSource "$scope_source" \
    --arg syncStatus "$sync_status" \
    --argjson syncIgnored "$sync_ignored" \
    --argjson syncError "$sync_error_json" \
    --slurpfile repos "$tmp_dir/repos.ndjson" \
    --argjson missingClones \
    "$(printf '%s\n' "${missing_clones[@]:-}" | jq -R . | jq -s 'map(select(length > 0))')" \
    '{
        scanDate: $scanDate,
        generatedAt: $generatedAt,
        config: $config,
        scopeSource: $scopeSource,
        sync: {
            status: $syncStatus,
            ignoredOutOfScopeFailures: $syncIgnored,
            error: $syncError
        },
        missingClones: $missingClones,
        repos: $repos
    }' >"$output"

severity_summary="$(jq -r '
    [.repos[].results[].extra.severity] | group_by(.) |
    map("\(.[0]) \(length)") | join(", ")' "$output" 2>/dev/null || true)"
[[ -n "$severity_summary" ]] || severity_summary="none"

log_success "Scanned $scanned of ${#scope_repos[@]} repositories ($scan_failures scan failures, ${#missing_clones[@]} missing clones)."
log_info "Findings by severity: $severity_summary"
log_info "Report written to $output"

if ((scanned == 0)); then
    log_error "No repository scanned successfully."
    exit 1
fi
