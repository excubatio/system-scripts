# Security Scripts

Security scanning utilities that run across every local repository in the
projects directory.

---

## `semgrep-scan-all.sh`

Syncs all repositories under `~/Projects` (via `npm run git:sync-all`), then
runs a Semgrep scan with the OWASP Top 10 ruleset (`p/owasp-top-ten`) on each
non-archived `excubatio` repository — `m11s` excluded, it is the work
repository — and writes one aggregated JSON report for the OpenCode **Scanner**
agent to triage. The agent classifies the critical and high findings and files
one `YYYY-MM-DD Semgrep scan` GitHub issue per repository; judging true or
false positives, and choosing remediation or suppression, belongs to the
**Fixer** agent.

### Usage

```bash
npm run security:semgrep-scan
bash security-scripts/semgrep-scan-all.sh ~/Projects --output /tmp/findings.json
```

### Features

- **Syncs first**: every repository is pulled to its default branch before
  scanning, so the scan always sees latest
- **Org scope from `gh`**: `gh repo list excubatio` (archived repositories
  excluded); falls back to local repositories whose origin remote points at
  `github.com/excubatio/` when `gh` is unavailable
- **Out-of-scope sync failures ignored**: `git:sync-all` also touches the work
  repository and local-only projects; a failure there is re-verified against
  the in-scope clones and only a scope failure is recorded
- **Per-repository isolation**: each scan runs under a timeout
  (`SEMGREP_SCAN_TIMEOUT`, default 600 seconds) with its error captured in the
  report — one slow or broken repository never kills the run
- **One aggregated report**: `~/.local/state/scanner/semgrep-findings.json`
  (`--output` or `SEMGREP_SCAN_OUTPUT` to override) with each repository's
  head commit, branch, findings, and errors
- **Findings are data**: exit 0 whenever the scan ran, 1 only when it could
  not run at all (semgrep or the ruleset unavailable, or no repository scanned
  successfully)

### Requirements

- `git`, `jq`, `npm`, and `semgrep` on `PATH`
- `gh` (or `GH_TOKEN`) for the org repository list; optional
