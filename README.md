# gh-secure

A CLI tool for assessing and enforcing GitHub repository security best practices. `gh-secure` audits classic Branch Protection, modern **GitHub Repository & Organization Rulesets**, GitHub Actions workflow permissions, Dependabot, Secret Scanning, and CodeQL default setup — and can losslessly remediate failing controls with `--apply`.

## Features

- **17 repository security checks** spanning branch/ruleset governance, Actions `GITHUB_TOKEN` permissions, Dependabot, Secret Scanning, and CodeQL
- **First-class GitHub Rulesets support** — recognizes active Repository and Organization Rulesets (`GET /repos/{owner}/{repo}/rules/branches/{branch}`) alongside classic Branch Protection, and bootstraps classic Branch Protection during `--apply` when a partial ruleset leaves sub-controls uncovered
- **Lossless Read-Modify-Write `--apply`** — preserves existing reviewer counts, Code Owner requirements, push restrictions, bypass allowances, linear history, and status check contexts
- **Single-flight `RepoSnapshot` caching** — coalesces concurrent in-flight GitHub REST calls across check evaluations
- **Clean `--json` output** — routes all logs and interactive prompts to `STDERR` (with secret redaction and terminal escape sanitization) so `STDOUT` emits pure JSON
- **Flexible authentication** — supports `GITHUB_TOKEN` (classic PATs, Fine-Grained PATs, and GitHub App installation tokens), `--gh-user`, `*os.Root`-confined OAuth Device Flow cache (`0700`/`0600`), and automatic `gh auth token` CLI fallback

## Quick Start

### Prerequisites

- Go `1.26` or later

### Build & Verify (`Makefile` Targets)

```bash
make build      # Compile bin/gh-secure (-trimpath)
make test       # Run all unit & integration tests with -race and coverage
make vet        # Run go vet ./...
make lint       # Run go vet + golangci-lint (v2.15.0)
make vulncheck  # Scan dependencies & call graph with govulncheck (v1.10.0)
make check      # Full gate: go mod verify, lint, test, vulncheck, and build
make run OWNER=<owner> NAME=<repo>  # Build and run an assessment scan
make login CLIENT_ID=<client_id>    # Authenticate via GitHub OAuth Device Flow
make logout     # Clear cached OAuth token
make clean      # Remove bin/ and coverage.out
make help       # List all Makefile targets
```

### Authentication Precedence

`gh-secure` resolves credentials in the following order:

1. `--login --client-id <CLIENT_ID>` — interactive OAuth Device Flow (saved atomically inside an `*os.Root`-confined `0700` directory at `<UserConfigDir>/gh-secure/token.json` with `0600` permissions)
2. `--gh-user <username>` — explicit GitHub CLI account (`gh auth token --user <username>`)
3. `GITHUB_TOKEN` environment variable (supports classic PATs, Fine-Grained PATs, GitHub App installation tokens, and GitHub Actions `secrets.GITHUB_TOKEN`)
4. Cached token from `<UserConfigDir>/gh-secure/token.json`
5. Authenticated GitHub CLI (`gh auth token`) fallback

Required classic token scopes: `repo`, `read:org` (or equivalent Fine-Grained PAT / GitHub App repository Administration, Contents, Pull Requests, Metadata, and Secret/Code Scanning permissions).

### Run an Assessment or Dry-Run

`--assess`, `--apply`, and `--dry-run` are mutually exclusive modes (`--assess` is the default when none is passed):

```bash
# Human-readable table (default --assess mode)
./bin/gh-secure --owner <owner> --name <repo>

# Machine-readable JSON report on STDOUT
./bin/gh-secure --owner <owner> --name <repo> --json

# Preview planned --apply remediations without mutating settings (exits 1 if drift is detected)
./bin/gh-secure --owner <owner> --name <repo> --dry-run
```

### Apply Remediation

```bash
./bin/gh-secure --owner <owner> --name <repo> --apply --required-checks "CI / Build, Lint, Race Test & Vulncheck"

# Skip the 5-second Ctrl+C safety countdown
./bin/gh-secure --owner <owner> --name <repo> --apply --force
```

## `--json` Output Schema

When `--json` is passed, `gh-secure` writes a single `JSONReport` document to `STDOUT` and sends all diagnostic logs to `STDERR`:

```json
{
  "repository": "acme/service",
  "mode": "assess",
  "results": [
    {
      "name": "branch_protection",
      "description": "Default branch has protection rules enabled",
      "severity": "CRITICAL",
      "status": "PASS",
      "detail": "enabled (via ruleset)"
    },
    {
      "name": "signed_commits",
      "description": "Requires all commits to be cryptographically signed",
      "severity": "MEDIUM",
      "status": "FAIL",
      "detail": "not enabled",
      "planned_action": "require signed commits on default branch"
    }
  ],
  "summary": {
    "total": 17,
    "passed": 16,
    "failed": 1,
    "skipped": 0,
    "errors": 0
  }
}
```

- `mode`: `"assess"`, `"dry-run"`, or `"apply"` (`planned_action` is populated on failing checks in `"dry-run"` mode)
- `severity`: `"CRITICAL"`, `"HIGH"`, `"MEDIUM"`, or `"LOW"`
- `status`: `"PASS"`, `"FAIL"`, `"SKIP"`, or `"ERROR"`

## Security Checks (`17` Total)

| Severity | Check | Description |
| :--- | :--- | :--- |
| `CRITICAL` | `branch_protection` | Default branch has classic branch protection or active Ruleset rules |
| `CRITICAL` | `require_pr_reviews` | PRs require approving reviews (and Code Owners when `--require-codeowners` is set) |
| `CRITICAL` | `vulnerability_alerts` | Dependabot vulnerability alerts are enabled |
| `CRITICAL` | `secret_scanning` | Secret scanning detects leaked credentials ¹ |
| `CRITICAL` | `secret_scanning_push_protection` | Push protection blocks commits containing secrets ¹ |
| `HIGH` | `dismiss_stale_reviews` | Stale PR approvals are dismissed when new commits are pushed |
| `HIGH` | `require_status_checks` | Strict CI status checks (and `--required-checks` contexts) must pass before merge |
| `HIGH` | `enforce_admins` | Classic protection and all governing Rulesets enforce rules on admins with zero active bypass actors ³ |
| `HIGH` | `force_push_protection` | Non-fast-forward force pushes are blocked on the default branch |
| `HIGH` | `branch_deletion_protection` | Default branch is protected from deletion |
| `HIGH` | `actions_workflow_permissions` | GitHub Actions `GITHUB_TOKEN` defaults to `read` and cannot approve PR reviews ⁴ |
| `HIGH` | `dependabot_security_updates` | Dependabot automated security update PRs are enabled and unpaused |
| `MEDIUM` | `signed_commits` | Commits on the default branch must be cryptographically signed |
| `MEDIUM` | `conversation_resolution` | PR review threads must be resolved before merging |
| `MEDIUM` | `code_scanning_default_setup` | CodeQL code scanning default setup is `configured` ¹ |
| `MEDIUM` | `private_vulnerability_reporting` | Researchers can report vulnerabilities privately ² |
| `LOW` | `delete_branch_on_merge` | Head branches are automatically deleted after PR merge |

¹ Requires a public repository or GitHub Advanced Security (GHAS) on private repositories (degrades to `SKIP` when unsupported by plan or repository languages).  
² Supported on public repositories only.  
³ Degrades to `SKIP` if a read-only token lacks write visibility to inspect governing Ruleset `bypass_actors`.  
⁴ Degrades to `SKIP` when GitHub Actions is disabled on the repository or locked by organization policy.

## CLI Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--owner` | *(required)* | Repository owner (`[a-zA-Z0-9_-]`, user or organization) |
| `--name` | *(required)* | Repository name (`[a-zA-Z0-9._-]`) |
| `--assess` | `true` | Run security posture assessment (default when `--apply` and `--dry-run` are unset) |
| `--apply` | `false` | Remediate failing checks and verify live post-remediation convergence |
| `--dry-run` | `false` | Preview planned `--apply` remediations without mutating settings (exits `1` when checks fail) |
| `--force` | `false` | Skip the 5-second safety delay before `--apply` |
| `--json` | `false` | Emit structured `JSONReport` to `STDOUT` (logs routed to `STDERR`) |
| `--debug` | `false` | Enable debug logging |
| `--min-reviewers` | `1` | Minimum required approving PR reviewers (`1`–`6`) |
| `--required-checks` | *(none)* | Comma-separated required CI status check contexts |
| `--require-codeowners` | `false` | Require Code Owner review on PRs |
| `--login` | `false` | Authenticate interactively via GitHub OAuth Device Flow |
| `--client-id` | *(none)* | GitHub OAuth App Client ID (required with `--login`) |
| `--gh-user` | *(none)* | GitHub CLI username to authenticate as (`gh auth token --user`) |
| `--logout` | `false` | Delete cached local token |
| `--revoke` | `false` | Delete cached local token and open GitHub token settings in browser |

## Exit Codes

- `0`: All applicable checks passed (and zero API, remediation, or `STDOUT` write errors occurred)
- `1`: One or more checks failed (including `--dry-run` drift detection) or encountered an API / remediation / output error
- `2`: Invalid CLI flags, conflicting options, or disallowed slug/argument syntax
- `130`: Cancelled via `SIGINT` / `SIGTERM` (`Ctrl+C`)

## License

Apache License 2.0 — see [LICENSE](LICENSE).
