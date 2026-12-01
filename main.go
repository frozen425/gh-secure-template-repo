package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/google/go-github/v93/github"

	"github.com/frozen425/gh-secure-template-repo/internal/auth"
	applog "github.com/frozen425/gh-secure-template-repo/internal/log"
	"github.com/frozen425/gh-secure-template-repo/settings"
)

const (
	exitOK          = 0
	exitFailed      = 1
	exitUsage       = 2
	exitInterrupted = 130

	defaultAPITimeout = 30 * time.Second
	defaultApplyDelay = 5 * time.Second
)

var (
	githubOwnerRe    = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9_-]{0,37}[a-zA-Z0-9])?$`)
	githubRepoNameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,100}$`)
	githubClientIDRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,128}$`)
)

// authFlags are parsed early and may short-circuit before repo flags are needed.
type authFlags struct {
	Login    bool
	Logout   bool
	Revoke   bool
	ClientID string
	GHUser   string
}

func boolCount(flags ...bool) int {
	n := 0
	for _, f := range flags {
		if f {
			n++
		}
	}
	return n
}

func parseFlags(args []string, errOut io.Writer) (*settings.Config, *authFlags, error) {
	config := &settings.Config{}
	af := &authFlags{}

	fs := flag.NewFlagSet("gh-secure", flag.ContinueOnError)
	fs.SetOutput(errOut)

	fs.StringVar(&config.Owner, "owner", "", "Repository owner (user or organization)")
	fs.StringVar(&config.Name, "name", "", "Repository name")
	fs.BoolVar(&config.Assess, "assess", false, "Run security assessment (default when no mode flag is set)")
	fs.BoolVar(&config.Apply, "apply", false, "Apply remediation to failing checks")
	fs.BoolVar(&config.DryRun, "dry-run", false, "Preview planned remediations without modifying repository settings")
	fs.BoolVar(&config.ForceUpdate, "force", false, "Skip the 5-second safety delay before --apply")
	fs.BoolVar(&config.Debug, "debug", false, "Enable debug logging")
	fs.BoolVar(&config.JSONOutput, "json", false, "Output results as machine-readable JSON on STDOUT")

	// Configurable check parameters.
	fs.IntVar(&config.MinReviewers, "min-reviewers", 1, "Minimum required approving PR reviewers (1-6)")
	fs.StringVar(&config.RawRequiredChecks, "required-checks", "", "Comma-separated status check contexts that must pass (e.g. 'ci/build,lint')")
	fs.BoolVar(&config.RequireCodeOwners, "require-codeowners", false, "Require Code Owner reviews on PRs")

	// Auth flags.
	fs.BoolVar(&af.Login, "login", false, "Authenticate via OAuth device flow")
	fs.BoolVar(&af.Logout, "logout", false, "Clear cached authentication token")
	fs.BoolVar(&af.Revoke, "revoke", false, "Clear local cache and open GitHub settings to revoke server-side")
	fs.StringVar(&af.ClientID, "client-id", "", "GitHub OAuth App client ID (required for --login)")
	fs.StringVar(&af.GHUser, "gh-user", "", "GitHub CLI account username to authenticate as (via `gh auth token --user`)")

	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}

	if fs.NArg() > 0 {
		return nil, nil, fmt.Errorf("unexpected positional argument(s): %s", applog.SanitizeTerminal(strings.Join(fs.Args(), " ")))
	}

	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})

	if boolCount(config.Assess, config.Apply, config.DryRun) > 1 {
		return nil, nil, errors.New("--assess, --apply, and --dry-run are mutually exclusive")
	}

	if boolCount(af.Login, af.Logout, af.Revoke) > 1 {
		return nil, nil, errors.New("--login, --logout, and --revoke are mutually exclusive")
	}

	config.Owner = strings.TrimSpace(config.Owner)
	config.Name = strings.TrimSpace(config.Name)
	af.ClientID = strings.TrimSpace(af.ClientID)
	af.GHUser = strings.TrimSpace(af.GHUser)

	hasScanFlags := config.Owner != "" ||
		config.Name != "" ||
		visited["assess"] ||
		visited["apply"] ||
		visited["dry-run"] ||
		visited["force"] ||
		visited["json"] ||
		visited["min-reviewers"] ||
		visited["required-checks"] ||
		visited["require-codeowners"]

	if af.Logout || af.Revoke {
		if hasScanFlags || visited["client-id"] || visited["gh-user"] || af.ClientID != "" || af.GHUser != "" {
			return nil, nil, errors.New("--logout and --revoke cannot be combined with repository scan/apply, --json, or login flags")
		}
		return config, af, nil
	}

	if !af.Login && (visited["client-id"] || af.ClientID != "") {
		return nil, nil, errors.New("--client-id can only be used with --login")
	}

	if af.ClientID != "" && !githubClientIDRe.MatchString(af.ClientID) {
		return nil, nil, fmt.Errorf("invalid --client-id %q", applog.SanitizeTerminal(af.ClientID))
	}

	if af.Login {
		if visited["gh-user"] || af.GHUser != "" {
			return nil, nil, errors.New("--login and --gh-user are mutually exclusive")
		}
		if af.ClientID == "" {
			return nil, nil, errors.New("--client-id is required for --login")
		}
		if hasScanFlags && (config.Owner == "" || config.Name == "") {
			return nil, nil, errors.New("--owner and --name are both required when combining --login with scan, --apply, --dry-run, or --json flags")
		}
	}

	if af.GHUser != "" {
		validUser, uErr := auth.ValidateGHUser(af.GHUser)
		if uErr != nil {
			return nil, nil, uErr
		}
		af.GHUser = validUser
	}

	if config.MinReviewers < 1 || config.MinReviewers > 6 {
		return nil, nil, fmt.Errorf("--min-reviewers must be between 1 and 6 (got %d)", config.MinReviewers)
	}

	if config.RawRequiredChecks != "" {
		for c := range strings.SplitSeq(config.RawRequiredChecks, ",") {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			if len(c) > 255 || c != applog.SanitizeTerminal(c) {
				return nil, nil, fmt.Errorf("invalid status check context %q", applog.SanitizeTerminal(c))
			}
			config.RequiredChecks = append(config.RequiredChecks, c)
		}
	}

	if !config.Assess && !config.Apply && !config.DryRun {
		config.Assess = true
	}

	if !af.Login || hasScanFlags {
		if config.Owner == "" {
			return nil, nil, errors.New("repository owner (--owner) is required")
		}
		if config.Name == "" {
			return nil, nil, errors.New("repository name (--name) is required")
		}
		if !githubOwnerRe.MatchString(config.Owner) {
			return nil, nil, fmt.Errorf("invalid repository owner %q", applog.SanitizeTerminal(config.Owner))
		}
		if !githubRepoNameRe.MatchString(config.Name) || config.Name == "." || config.Name == ".." {
			return nil, nil, fmt.Errorf("invalid repository name %q", applog.SanitizeTerminal(config.Name))
		}
	}

	return config, af, nil
}

func createGitHubClient(token string) (*github.Client, error) {
	return github.NewClient(
		github.WithAuthToken(token),
		github.WithTimeout(defaultAPITimeout),
	)
}

func getRepoInfo(ctx context.Context, client *github.Client, config *settings.Config, caps *settings.TokenCapabilities) (*settings.RepoInfo, error) {
	repo, resp, err := client.Repositories.Get(ctx, config.Owner, config.Name)
	if err != nil {
		if resp != nil && resp.StatusCode == 404 {
			return nil, fmt.Errorf("repository %s/%s not found or inaccessible to authenticated user %q (if using multiple gh accounts, pass --gh-user <username>)",
				config.Owner, config.Name, caps.Login)
		}
		return nil, err
	}

	isOrg := strings.EqualFold(repo.GetOwner().GetType(), "Organization")
	isPro := caps.IsPro
	isEnterprise := caps.IsEnterprise
	if isOrg {
		// Organization repositories derive paid feature entitlements strictly from
		// the organization's plan (Team / Enterprise), never personal user plans.
		isPro = false
		isEnterprise = false
		settings.EnrichOrgPlan(ctx, client, caps, config.Owner)
		switch strings.ToLower(caps.OrgPlan) {
		case "team":
			isPro = true
		case "enterprise":
			isPro = true
			isEnterprise = true
		}
	}

	hasGHAS := false
	if sa := repo.GetSecurityAndAnalysis(); sa != nil {
		if sa.GetAdvancedSecurity().GetStatus() == "enabled" ||
			sa.GetCodeSecurity().GetStatus() == "enabled" ||
			sa.GetSecretScanning().GetStatus() == "enabled" {
			hasGHAS = true
		}
	}

	info := &settings.RepoInfo{
		IsOrg:            isOrg,
		IsPrivate:        repo.GetPrivate(),
		IsPro:            isPro,
		IsEnterprise:     isEnterprise,
		HasGHAS:          hasGHAS,
		PlanName:         caps.PlanName,
		OrgPlan:          caps.OrgPlan,
		HasIssues:        repo.GetHasIssues(),
		HasProjects:      repo.GetHasProjects(),
		HasWiki:          repo.GetHasWiki(),
		DefaultBranch:    repo.GetDefaultBranch(),
		AllowSquashMerge: repo.GetAllowSquashMerge(),
		AllowMergeCommit: repo.GetAllowMergeCommit(),
		AllowRebaseMerge: repo.GetAllowRebaseMerge(),
	}
	info.SetSnapshot(settings.NewRepoSnapshot(repo))
	return info, nil
}

// registerAllSettings adds all 17 security checks in dependency order.
// Order matters for --apply:
//   - branch_protection runs first among branch-protection checks
//   - enforce_admins runs last among branch-protection checks so any classic
//     protection bootstrapped on a partial-ruleset repo also enforces admins
//   - vulnerability_alerts runs before dependabot_security_updates
//   - secret_scanning runs before secret_scanning_push_protection
func registerAllSettings(registry *settings.SecuritySettingsRegistry) {
	// 1. Foundation: branch protection must exist before sub-settings.
	registry.RegisterSetting("branch_protection", settings.NewBranchProtectionManager())

	// 2. Branch protection / ruleset sub-settings (enforce_admins last).
	registry.RegisterSetting("signed_commits", settings.NewSignedCommitsManager())
	registry.RegisterSetting("require_pr_reviews", settings.NewRequirePRReviewsManager())
	registry.RegisterSetting("dismiss_stale_reviews", settings.NewDismissStaleReviewsManager())
	registry.RegisterSetting("conversation_resolution", settings.NewConversationResolutionManager())
	registry.RegisterSetting("require_status_checks", settings.NewRequireStatusChecksManager())
	registry.RegisterSetting("force_push_protection", settings.NewForcePushProtectionManager())
	registry.RegisterSetting("branch_deletion_protection", settings.NewBranchDeletionProtectionManager())
	registry.RegisterSetting("enforce_admins", settings.NewEnforceAdminsManager())

	// 3. Repository & GitHub Actions governance settings.
	registry.RegisterSetting("delete_branch_on_merge", settings.NewDeleteBranchOnMergeManager())
	registry.RegisterSetting("actions_workflow_permissions", settings.NewActionsWorkflowPermissionsManager())

	// 4. Dependabot & supply-chain security features.
	registry.RegisterSetting("vulnerability_alerts", settings.NewVulnerabilityAlertsManager())
	registry.RegisterSetting("dependabot_security_updates", settings.NewDependabotSecurityUpdatesManager())

	// 5. Secret scanning, code scanning & researcher disclosure features.
	registry.RegisterSetting("secret_scanning", settings.NewSecretScanningManager())
	registry.RegisterSetting("secret_scanning_push_protection", settings.NewSecretScanningPushProtectionManager())
	registry.RegisterSetting("code_scanning_default_setup", settings.NewCodeScanningDefaultSetupManager())
	registry.RegisterSetting("private_vulnerability_reporting", settings.NewPrivateVulnReportingManager())
}

func printTokenSummary(logger applog.Logger, caps *settings.TokenCapabilities, source auth.AuthSource) {
	logger.Info("Token authenticated as: %s", caps.Login)
	logger.Info("Auth source: %s", source)
	plan := caps.PlanName
	if plan == "" {
		plan = "unknown"
	}
	logger.Info("Plan: %s", plan)
	if caps.IsFineGrained {
		logger.Info("Token type: fine-grained PAT or GitHub App (scope pre-screening unavailable)")
	} else {
		logger.Info("Token type: classic PAT / OAuth")
		if len(caps.Scopes) == 0 {
			logger.Info("Scopes: (none)")
		} else {
			logger.Info("Scopes: %s", strings.Join(caps.Scopes, ", "))
		}
	}
	if caps.OrgPlan != "" {
		logger.Info("Org plan: %s", caps.OrgPlan)
	}
}

func printAssessmentReport(logger applog.Logger, results []settings.AssessmentResult) {
	logger.Info("")
	logger.Info("%-8s  %-35s  %-8s  %s", "SEVERITY", "CHECK", "STATUS", "DETAIL")
	logger.Info("%-8s  %-35s  %-8s  %s", "--------", "-----", "------", "------")

	for _, r := range results {
		detail := r.Detail
		if r.PlannedAction != "" {
			detail = fmt.Sprintf("%s -> would %s", detail, r.PlannedAction)
		}
		logger.Info("%-8s  %-35s  %-8s  %s",
			r.Severity,
			r.Name,
			r.Status,
			detail,
		)
	}

	s := summarizeResults(results)

	logger.Info("")
	logger.Info("Summary: %d passed, %d failed, %d skipped, %d errors  (total: %d)",
		s.Passed, s.Failed, s.Skipped, s.Errors, s.Total)

	var skipped []settings.AssessmentResult
	var errored []settings.AssessmentResult
	for _, r := range results {
		switch r.Status {
		case settings.StatusSkipped:
			skipped = append(skipped, r)
		case settings.StatusError:
			errored = append(errored, r)
		}
	}

	if len(skipped) > 0 {
		logger.Warn("")
		logger.Warn("Skipped checks:")
		for _, r := range skipped {
			logger.Warn("  %-35s  %s", r.Name, r.Detail)
		}
	}

	if len(errored) > 0 {
		logger.Error("")
		logger.Error("Errors:")
		for _, r := range errored {
			logger.Error("  %-35s  %s", r.Name, r.Detail)
		}
	}

	logger.Info("")
}

// JSONReport is the top-level structure for --json output.
type JSONReport struct {
	Repository string                      `json:"repository"`
	Mode       string                      `json:"mode"`
	Results    []settings.AssessmentResult `json:"results"`
	Summary    JSONSummary                 `json:"summary"`
}

// JSONSummary summarizes pass/fail/skip/error counts.
type JSONSummary struct {
	Total   int `json:"total"`
	Passed  int `json:"passed"`
	Failed  int `json:"failed"`
	Skipped int `json:"skipped"`
	Errors  int `json:"errors"`
}

func summarizeResults(results []settings.AssessmentResult) JSONSummary {
	var s JSONSummary
	for _, r := range results {
		switch r.Status {
		case settings.StatusPass:
			s.Passed++
		case settings.StatusFail:
			s.Failed++
		case settings.StatusSkipped:
			s.Skipped++
		case settings.StatusError:
			s.Errors++
		}
	}
	s.Total = len(results)
	return s
}

func printJSONReport(stdout io.Writer, config *settings.Config, mode string, results []settings.AssessmentResult) error {
	report := JSONReport{
		Repository: config.Owner + "/" + config.Name,
		Mode:       mode,
		Results:    results,
		Summary:    summarizeResults(results),
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, string(data))
	return err
}

func outputReport(stdout io.Writer, logger applog.Logger, config *settings.Config, mode string, results []settings.AssessmentResult) error {
	if config.JSONOutput {
		if err := printJSONReport(stdout, config, mode, results); err != nil {
			logger.Error("Failed to write JSON report: %v", err)
			return err
		}
		return nil
	}
	printAssessmentReport(logger, results)
	return nil
}

// runnerDeps allows tests to inject mock clients, auth options, and deterministic countdown hooks.
type runnerDeps struct {
	authOpts         *auth.ResolverOptions
	newClient        func(token string) (*github.Client, error)
	applyDelay       time.Duration
	onCountdownStart func()
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, deps runnerDeps) int {
	config, af, err := parseFlags(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", applog.ScrubLogMessage(err.Error()))
		return exitUsage
	}

	infoWriter := stdout
	if config.JSONOutput {
		infoWriter = stderr
	}
	logger := applog.NewLoggerWithWriters(config.Debug, infoWriter, stderr)

	if af.Revoke {
		var rErr error
		if deps.authOpts != nil {
			rErr = auth.RevokeWithOptions(logger, *deps.authOpts)
		} else {
			rErr = auth.Revoke(logger)
		}
		if rErr != nil {
			logger.Error("Revoke failed: %v", rErr)
			return exitFailed
		}
		return exitOK
	}

	if af.Logout {
		var lErr error
		if deps.authOpts != nil && deps.authOpts.Store != nil {
			lErr = auth.LogoutWithStore(logger, deps.authOpts.Store)
		} else {
			lErr = auth.Logout(logger)
		}
		if lErr != nil {
			logger.Error("Logout failed: %v", lErr)
			return exitFailed
		}
		return exitOK
	}

	var authResult *auth.AuthResult
	if deps.authOpts != nil {
		opts := *deps.authOpts
		if af.GHUser != "" {
			opts.GHUser = af.GHUser
		}
		authResult, err = auth.ResolveTokenWithOptions(ctx, logger, af.ClientID, af.Login, opts)
	} else {
		authResult, err = auth.ResolveToken(ctx, logger, af.ClientID, af.Login, af.GHUser)
	}
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return exitInterrupted
		}
		logger.Error("%v", err)
		return exitFailed
	}

	if af.Login && config.Name == "" {
		return exitOK
	}

	clientFactory := deps.newClient
	if clientFactory == nil {
		clientFactory = createGitHubClient
	}
	client, err := clientFactory(authResult.Token)
	if err != nil {
		logger.Error("Failed to initialize GitHub client: %v", err)
		return exitFailed
	}

	caps, err := settings.DetectTokenCapabilities(ctx, client, "")
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return exitInterrupted
		}
		logger.Error("Failed to detect token capabilities: %v", err)
		return exitFailed
	}

	repoInfo, err := getRepoInfo(ctx, client, config, caps)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return exitInterrupted
		}
		logger.Error("Failed to get repository info: %v", err)
		return exitFailed
	}

	printTokenSummary(logger, caps, authResult.Source)

	registry := settings.NewSecuritySettingsRegistry(logger, caps)
	registerAllSettings(registry)

	if config.DryRun {
		logger.Info("Running in dry-run mode — previewing planned remediations (no changes applied)")
		results := registry.AssessAll(ctx, client, *config, repoInfo)
		if err := outputReport(stdout, logger, config, "dry-run", results); err != nil {
			return exitFailed
		}
		s := summarizeResults(results)
		if s.Errors > 0 {
			logger.Error("%d check(s) encountered API errors during dry-run", s.Errors)
			return exitFailed
		}
		if s.Failed > 0 {
			logger.Info("%d check(s) would be remediated by --apply", s.Failed)
			return exitFailed
		}
		logger.Info("All checks passing — nothing to remediate.")
		return exitOK
	}

	if config.Apply {
		if !config.ForceUpdate {
			delay := deps.applyDelay
			if delay <= 0 {
				delay = defaultApplyDelay
			}
			logger.Warn("--apply will modify repository settings. Use --force to skip this delay.")
			logger.Info("Proceeding in %s... (Ctrl+C to cancel)", delay)
			timer := time.NewTimer(delay)
			if deps.onCountdownStart != nil {
				deps.onCountdownStart()
			}
			select {
			case <-ctx.Done():
				timer.Stop()
				logger.Warn("Cancelled before applying changes.")
				return exitInterrupted
			case <-timer.C:
			}
		}
		logger.Info("Applying remediation to %s/%s ...", config.Owner, config.Name)
		results := registry.ApplyAll(ctx, client, *config, repoInfo)
		if err := outputReport(stdout, logger, config, "apply", results); err != nil {
			return exitFailed
		}

		s := summarizeResults(results)
		if s.Failed > 0 || s.Errors > 0 {
			logger.Error("%d check(s) failing and %d error(s) after remediation", s.Failed, s.Errors)
			return exitFailed
		}
		logger.Info("All checks passing.")
		return exitOK
	}

	logger.Info("Assessing security posture for %s/%s ...", config.Owner, config.Name)
	results := registry.AssessAll(ctx, client, *config, repoInfo)
	if err := outputReport(stdout, logger, config, "assess", results); err != nil {
		return exitFailed
	}

	s := summarizeResults(results)
	if s.Failed > 0 || s.Errors > 0 {
		logger.Error("%d check(s) failing and %d error(s)", s.Failed, s.Errors)
		return exitFailed
	}
	logger.Info("All checks passing.")
	return exitOK
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, runnerDeps{applyDelay: defaultApplyDelay}))
}
