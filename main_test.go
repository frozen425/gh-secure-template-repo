package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"

	"github.com/frozen425/gh-secure-template-repo/internal/auth"
	"github.com/frozen425/gh-secure-template-repo/settings"
)

func newMockGitHubServer(t *testing.T, allPassing bool, failEnable bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	mux.HandleFunc("/user", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-OAuth-Scopes", "repo, read:org")
		_ = json.NewEncoder(w).Encode(&github.User{
			Login: new("tester"),
			Plan:  &github.Plan{Name: new("pro")},
		})
	})

	mux.HandleFunc("/repos/acme/demo", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch && failEnable {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(&github.Repository{
			Owner:               &github.User{Login: new("acme"), Type: new("User")},
			Name:                new("demo"),
			DefaultBranch:       new("main"),
			Private:             new(false),
			DeleteBranchOnMerge: new(allPassing),
			SecurityAndAnalysis: &github.SecurityAndAnalysis{
				SecretScanning:               &github.SecretScanning{Status: new(ternaryStr(allPassing, "enabled", "disabled"))},
				SecretScanningPushProtection: &github.SecretScanningPushProtection{Status: new(ternaryStr(allPassing, "enabled", "disabled"))},
			},
		})
	})

	mux.HandleFunc("/repos/acme/demo/branches/main/protection", func(w http.ResponseWriter, r *http.Request) {
		if !allPassing && r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodPut && failEnable {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		checks := []*github.RequiredStatusCheck{{Context: "ci/test"}}
		_ = json.NewEncoder(w).Encode(&github.Protection{
			EnforceAdmins:                  &github.AdminEnforcement{Enabled: true},
			AllowForcePushes:               &github.AllowForcePushes{Enabled: false},
			AllowDeletions:                 &github.AllowDeletions{Enabled: false},
			RequiredConversationResolution: &github.RequiredConversationResolution{Enabled: true},
			RequiredSignatures:             &github.SignaturesProtectedBranch{Enabled: new(true)},
			RequiredPullRequestReviews: &github.PullRequestReviewsEnforcement{
				RequiredApprovingReviewCount: 1,
				DismissStaleReviews:          true,
				RequireCodeOwnerReviews:      false,
			},
			RequiredStatusChecks: &github.RequiredStatusChecks{
				Strict: true,
				Checks: &checks,
			},
		})
	})

	mux.HandleFunc("/repos/acme/demo/rules/branches/main", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	mux.HandleFunc("/repos/acme/demo/actions/permissions/workflow", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && failEnable {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(&github.DefaultWorkflowPermissionRepository{
			DefaultWorkflowPermissions:   new(ternaryStr(allPassing, "read", "write")),
			CanApprovePullRequestReviews: new(!allPassing),
		})
	})

	mux.HandleFunc("/repos/acme/demo/vulnerability-alerts", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && failEnable {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if allPassing {
			w.WriteHeader(http.StatusNoContent)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
	})

	mux.HandleFunc("/repos/acme/demo/automated-security-fixes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && failEnable {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(&github.AutomatedSecurityFixes{
			Enabled: new(allPassing),
			Paused:  new(false),
		})
	})

	mux.HandleFunc("/repos/acme/demo/code-scanning/default-setup", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch && failEnable {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(&github.DefaultSetupConfiguration{
			State: new(ternaryStr(allPassing, "configured", "not-configured")),
		})
	})

	mux.HandleFunc("/repos/acme/demo/private-vulnerability-reporting", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && failEnable {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if allPassing {
			_, _ = w.Write([]byte(`{"enabled":true}`))
		} else {
			_, _ = w.Write([]byte(`{"enabled":false}`))
		}
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func ternaryStr(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

func clientFactoryForServer(t *testing.T, srv *httptest.Server) func(string) (*github.Client, error) {
	t.Helper()
	return func(token string) (*github.Client, error) {
		base := srv.URL + "/"
		return github.NewClient(
			github.WithAuthToken(token),
			github.WithHTTPClient(srv.Client()),
			github.WithURLs(&base, &base),
		)
	}
}

func TestParseFlags_Validation(t *testing.T) {
	badInputs := []struct {
		name string
		args []string
	}{
		{"missing_owner", []string{"--name", "repo"}},
		{"missing_name", []string{"--owner", "acme"}},
		{"min_reviewers_zero", []string{"--owner", "acme", "--name", "repo", "--min-reviewers", "0"}},
		{"min_reviewers_seven", []string{"--owner", "acme", "--name", "repo", "--min-reviewers", "7"}},
		{"owner_path_smuggling", []string{"--owner", "acme/evil", "--name", "repo"}},
		{"owner_query_smuggling", []string{"--owner", "acme?x=1", "--name", "repo"}},
		{"owner_fragment_smuggling", []string{"--owner", "acme#frag", "--name", "repo"}},
		{"owner_leading_dash", []string{"--owner=-flag", "--name", "repo"}},
		{"name_path_smuggling", []string{"--owner", "acme", "--name", "demo/protection"}},
		{"name_fragment_smuggling", []string{"--owner", "acme", "--name", "demo#frag"}},
		{"name_dot", []string{"--owner", "acme", "--name", "."}},
		{"name_dotdot", []string{"--owner", "acme", "--name", ".."}},
		{"gh_user_flag_injection", []string{"--owner", "acme", "--name", "repo", "--gh-user", " -h"}},
		{"gh_user_slash", []string{"--owner", "acme", "--name", "repo", "--gh-user", "u/v"}},
		{"client_id_injection", []string{"--login", "--client-id", "abc&evil=1"}},
		{"login_missing_client_id", []string{"--login"}},
		{"login_half_repo_owner_only", []string{"--login", "--client-id", "Iv1.abc123", "--owner", "acme"}},
		{"login_half_repo_name_only", []string{"--login", "--client-id", "Iv1.abc123", "--name", "demo"}},
		{"login_with_apply_missing_repo", []string{"--login", "--client-id", "Iv1.abc123", "--apply"}},
		{"login_with_dry_run_missing_repo", []string{"--login", "--client-id", "Iv1.abc123", "--dry-run"}},
		{"login_with_json_missing_repo", []string{"--login", "--client-id", "Iv1.abc123", "--json"}},
		{"login_with_gh_user_conflict", []string{"--login", "--client-id", "Iv1.abc123", "--gh-user", "octocat"}},
		{"client_id_without_login", []string{"--owner", "acme", "--name", "demo", "--client-id", "Iv1.abc123"}},
		{"logout_with_json", []string{"--logout", "--json"}},
		{"revoke_with_json", []string{"--revoke", "--json"}},
		{"positional_args_drop_flags", []string{"--owner", "acme", "--name", "demo", "typo", "--dry-run"}},
		{"assess_and_apply_conflict", []string{"--owner", "acme", "--name", "demo", "--assess", "--apply"}},
		{"apply_and_dry_run_conflict", []string{"--owner", "acme", "--name", "demo", "--apply", "--dry-run"}},
		{"assess_and_dry_run_conflict", []string{"--owner", "acme", "--name", "demo", "--assess", "--dry-run"}},
		{"login_and_logout_conflict", []string{"--login", "--logout"}},
		{"logout_with_apply", []string{"--logout", "--owner", "acme", "--name", "demo", "--apply"}},
		{"revoke_with_owner", []string{"--revoke", "--owner", "acme", "--name", "demo"}},
		{"required_checks_control_char", []string{"--owner", "acme", "--name", "demo", "--required-checks", "ci/ok,bad\x1b[31m"}},
	}

	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			var errBuf bytes.Buffer
			if _, _, err := parseFlags(tc.args, &errBuf); err == nil {
				t.Fatalf("parseFlags(%v) expected error, got nil", tc.args)
			}
		})
	}

	var errBuf bytes.Buffer
	cfg, af, err := parseFlags([]string{"--owner", "acme_emu", "--name", "repo.v2-test", "--gh-user", "gomez_jgsw", "--required-checks", " ci/a , ci/b , "}, &errBuf)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if af.GHUser != "gomez_jgsw" {
		t.Errorf("GHUser = %q, want gomez_jgsw", af.GHUser)
	}
	if len(cfg.RequiredChecks) != 2 || cfg.RequiredChecks[0] != "ci/a" || cfg.RequiredChecks[1] != "ci/b" {
		t.Errorf("unexpected RequiredChecks: %v", cfg.RequiredChecks)
	}
}

// TestRun_JSONOutputIsPureAndExitCodeMatchesPosture verifies --json keeps STDOUT
// strictly valid JSON with zero log pollution, and exits 0 when all 17 checks pass.
func TestRun_JSONOutputIsPureAndExitCodeMatchesPosture(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ghp_test")
	srv := newMockGitHubServer(t, true, false)

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--owner", "acme", "--name", "demo", "--json"}, &stdout, &stderr, runnerDeps{
		authOpts:  &auth.ResolverOptions{Store: auth.NewTokenStoreWithDir(t.TempDir())},
		newClient: clientFactoryForServer(t, srv),
	})
	if code != exitOK {
		t.Fatalf("code = %d, want 0; stderr=%s", code, stderr.String())
	}

	var report JSONReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("STDOUT was not pure JSON: %v\nraw stdout:\n%s", err, stdout.String())
	}
	if report.Summary.Total != 17 || report.Summary.Passed != 17 {
		t.Errorf("unexpected summary: %+v", report.Summary)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("broken pipe")
}

func TestRun_BrokenJSONStdoutReturnsExitFailed(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ghp_test")
	srv := newMockGitHubServer(t, true, false)

	var stderr bytes.Buffer
	code := run(context.Background(), []string{"--owner", "acme", "--name", "demo", "--json"}, failingWriter{}, &stderr, runnerDeps{
		authOpts:  &auth.ResolverOptions{Store: auth.NewTokenStoreWithDir(t.TempDir())},
		newClient: clientFactoryForServer(t, srv),
	})
	if code != exitFailed {
		t.Fatalf("code = %d, want %d when JSON STDOUT write fails", code, exitFailed)
	}
}

func TestGetRepoInfo_PrivateNonGHASDisabledSecretScanningDoesNotSetHasGHAS(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/corp/priv", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(&github.Repository{
			Owner:         &github.User{Login: new("corp"), Type: new("Organization")},
			Name:          new("priv"),
			Private:       new(true),
			DefaultBranch: new("main"),
			SecurityAndAnalysis: &github.SecurityAndAnalysis{
				// GitHub returns status="disabled" on non-GHAS private repos!
				SecretScanning: &github.SecretScanning{Status: new("disabled")},
			},
		})
	})
	mux.HandleFunc("/orgs/corp", func(w http.ResponseWriter, _ *http.Request) {
		// Simulate caller without read:org (404) despite personal Pro plan!
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := clientFactoryForServer(t, srv)("ghp_tok")
	if err != nil {
		t.Fatalf("client: %v", err)
	}

	caps := &settings.TokenCapabilities{Login: "dev", PlanName: "pro", IsPro: true}
	info, err := getRepoInfo(context.Background(), client, &settings.Config{Owner: "corp", Name: "priv"}, caps)
	if err != nil {
		t.Fatalf("getRepoInfo: %v", err)
	}
	if info.HasGHAS {
		t.Fatal("HasGHAS was falsely true when SecretScanning.Status == disabled")
	}
	if info.IsPro || info.IsEnterprise {
		t.Fatalf("org repo inherited personal IsPro when org lookup failed: %+v", info)
	}
}

// TestRun_ApplyFailsClosedOnRemediationErrors verifies [CRIT-02]: when Enable()
// fails with HTTP 403 (StatusError), --apply MUST exit 1 and never print "All checks passing."
func TestRun_ApplyFailsClosedOnRemediationErrors(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ghp_test")
	srv := newMockGitHubServer(t, false, true)

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--owner", "acme", "--name", "demo", "--apply", "--force"}, &stdout, &stderr, runnerDeps{
		authOpts:  &auth.ResolverOptions{Store: auth.NewTokenStoreWithDir(t.TempDir())},
		newClient: clientFactoryForServer(t, srv),
	})
	if code != exitFailed {
		t.Fatalf("expected exitFailed (%d) on remediation 403 errors, got %d\nstdout:\n%s\nstderr:\n%s",
			exitFailed, code, stdout.String(), stderr.String())
	}
	if strings.Contains(stdout.String(), "All checks passing") {
		t.Fatal("CLI falsely printed 'All checks passing' despite remediation errors")
	}
}

func TestRun_DryRunLogoutRevokeAndCancelCountdown(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ghp_test")
	srv := newMockGitHubServer(t, false, false)
	store := auth.NewTokenStoreWithDir(t.TempDir())

	// 1. Dry-run exits non-zero when failing checks would be remediated, and populates planned actions.
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--owner", "acme", "--name", "demo", "--dry-run"}, &stdout, &stderr, runnerDeps{
		authOpts:  &auth.ResolverOptions{Store: store},
		newClient: clientFactoryForServer(t, srv),
	})
	if code != exitFailed || !strings.Contains(stdout.String(), "would ") {
		t.Fatalf("dry-run code=%d, stdout=%s", code, stdout.String())
	}

	// 2. Deterministic cancellation during 5s --apply countdown (zero wall-clock sleep).
	ctx, cancel := context.WithCancel(context.Background())
	stdout.Reset()
	stderr.Reset()
	code = run(ctx, []string{"--owner", "acme", "--name", "demo", "--apply"}, &stdout, &stderr, runnerDeps{
		authOpts:         &auth.ResolverOptions{Store: store},
		newClient:        clientFactoryForServer(t, srv),
		applyDelay:       5 * time.Second,
		onCountdownStart: cancel,
	})
	if code != exitInterrupted {
		t.Fatalf("cancelled countdown code = %d, want %d", code, exitInterrupted)
	}
	if !strings.Contains(stderr.String(), "Cancelled before applying changes.") {
		t.Fatalf("expected cancellation warning on stderr, got: %s", stderr.String())
	}

	// 3. --help returns 0, invalid flag returns exitUsage (2), failing --assess returns exitFailed (1).
	if c := run(context.Background(), []string{"--help"}, &stdout, &stderr, runnerDeps{}); c != exitOK {
		t.Fatalf("--help code = %d, want 0", c)
	}
	if c := run(context.Background(), []string{"--owner", "acme"}, &stdout, &stderr, runnerDeps{}); c != exitUsage {
		t.Fatalf("missing --name code = %d, want %d", c, exitUsage)
	}
	if c := run(context.Background(), []string{"--owner", "acme", "--name", "demo"}, &stdout, &stderr, runnerDeps{
		authOpts:  &auth.ResolverOptions{Store: store},
		newClient: clientFactoryForServer(t, srv),
	}); c != exitFailed {
		t.Fatalf("failing --assess code = %d, want %d", c, exitFailed)
	}
	if _, err := createGitHubClient("ghp_tok"); err != nil {
		t.Fatalf("createGitHubClient: %v", err)
	}

	// 4. Successful table --assess, org repo + fine-grained PAT token summary, and --login short-circuit.
	passSrv := newMockGitHubServer(t, true, false)
	stdout.Reset()
	stderr.Reset()
	if c := run(context.Background(), []string{"--owner", "acme", "--name", "demo", "--debug"}, &stdout, &stderr, runnerDeps{
		authOpts:  &auth.ResolverOptions{Store: store},
		newClient: clientFactoryForServer(t, passSrv),
	}); c != exitOK || !strings.Contains(stdout.String(), "All checks passing.") {
		t.Fatalf("passing table assess code=%d, stdout=%s", c, stdout.String())
	}

	// 5. Dry-run when all checks already pass returns exitOK.
	stdout.Reset()
	if c := run(context.Background(), []string{"--owner", "acme", "--name", "demo", "--dry-run"}, &stdout, &stderr, runnerDeps{
		authOpts:  &auth.ResolverOptions{Store: store},
		newClient: clientFactoryForServer(t, passSrv),
	}); c != exitOK {
		t.Fatalf("passing dry-run code=%d, want 0", c)
	}

	// 6. Org repo + fine-grained PAT + skipped check rendering in printAssessmentReport.
	orgMux := http.NewServeMux()
	orgMux.HandleFunc("/user", func(w http.ResponseWriter, _ *http.Request) {
		// No X-OAuth-Scopes -> fine-grained token!
		_ = json.NewEncoder(w).Encode(&github.User{Login: new("bot")})
	})
	orgMux.HandleFunc("/orgs/corp", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(&github.Organization{
			Login: new("corp"),
			Plan:  &github.Plan{Name: new("team")},
		})
	})
	orgMux.HandleFunc("/repos/corp/priv", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(&github.Repository{
			Owner:               &github.User{Login: new("corp"), Type: new("Organization")},
			Name:                new("priv"),
			Private:             new(true),
			DefaultBranch:       new("main"),
			DeleteBranchOnMerge: new(true),
		})
	})
	orgMux.HandleFunc("/repos/corp/priv/branches/main/protection", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	orgMux.HandleFunc("/repos/corp/priv/actions/permissions/workflow", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	orgMux.HandleFunc("/repos/corp/priv/vulnerability-alerts", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	orgMux.HandleFunc("/repos/corp/priv/automated-security-fixes", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(&github.AutomatedSecurityFixes{Enabled: new(true), Paused: new(true)})
	})
	orgSrv := httptest.NewServer(orgMux)
	defer orgSrv.Close()

	stdout.Reset()
	stderr.Reset()
	if c := run(context.Background(), []string{"--owner", "corp", "--name", "priv"}, &stdout, &stderr, runnerDeps{
		authOpts:  &auth.ResolverOptions{Store: store},
		newClient: clientFactoryForServer(t, orgSrv),
	}); c != exitFailed {
		t.Fatalf("expected exitFailed on org priv repo with errors/paused fixes, got %d", c)
	}
	if !strings.Contains(stderr.String(), "Skipped checks:") || !strings.Contains(stderr.String(), "Errors:") {
		t.Errorf("expected skipped and error sections in stderr, got:\n%s", stderr.String())
	}

	// 7. Successful --apply when target repo already converges returns exitOK.
	stdout.Reset()
	stderr.Reset()
	if c := run(context.Background(), []string{"--owner", "acme", "--name", "demo", "--apply", "--force"}, &stdout, &stderr, runnerDeps{
		authOpts:  &auth.ResolverOptions{Store: store},
		newClient: clientFactoryForServer(t, passSrv),
	}); c != exitOK {
		t.Fatalf("converged --apply code=%d, want 0", c)
	}

	// 8. --logout and --revoke short-circuit cleanly.
	code = run(context.Background(), []string{"--logout"}, &stdout, &stderr, runnerDeps{
		authOpts: &auth.ResolverOptions{Store: store},
	})
	if code != exitOK {
		t.Fatalf("logout code = %d, want 0", code)
	}

	code = run(context.Background(), []string{"--revoke"}, &stdout, &stderr, runnerDeps{
		authOpts: &auth.ResolverOptions{
			Store:     store,
			PromptOut: &stderr,
			BrowserFn: func(string) error { return nil },
		},
	})
	if code != exitOK {
		t.Fatalf("revoke code = %d, want 0", code)
	}
}
