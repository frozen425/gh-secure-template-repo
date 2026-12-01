package settings

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/google/go-github/v93/github"
)

func newTestClient(t *testing.T, handler http.Handler) *github.Client {
	t.Helper()
	s := httptest.NewServer(handler)
	t.Cleanup(s.Close)

	base := s.URL + "/"
	client, err := github.NewClient(
		github.WithHTTPClient(s.Client()),
		github.WithURLs(&base, &base),
	)
	if err != nil {
		t.Fatalf("github.NewClient: %v", err)
	}
	return client
}

func mustWriteJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Fatalf("encode JSON: %v", err)
	}
}

func TestDetectTokenCapabilities_ClassicPATAndOrgPlan(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/user", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-OAuth-Scopes", "repo, read:org, admin:repo_hook, admin:org")
		mustWriteJSON(t, w, &github.User{
			Login: new("testuser"),
			Plan:  &github.Plan{Name: new("free")},
		})
	})
	mux.HandleFunc("/orgs/acme", func(w http.ResponseWriter, _ *http.Request) {
		mustWriteJSON(t, w, &github.Organization{
			Login: new("acme"),
			Plan:  &github.Plan{Name: new("enterprise")},
		})
	})

	client := newTestClient(t, mux)
	caps, err := DetectTokenCapabilities(context.Background(), client, "acme")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if caps.Login != "testuser" {
		t.Errorf("login = %q, want testuser", caps.Login)
	}
	if caps.IsFineGrained {
		t.Error("expected classic PAT, got fine-grained")
	}
	if !caps.IsPro || !caps.IsEnterprise || caps.OrgPlan != "enterprise" {
		t.Errorf("expected enterprise org plan enrichment, got %+v", caps)
	}
	for _, s := range []string{"repo", "repo:status", "public_repo", "security_events", "read:org", "write:org", "write:repo_hook"} {
		if !caps.HasScope(s) {
			t.Errorf("expected HasScope(%q)=true", s)
		}
	}
	if caps.HasScope("delete_repo") {
		t.Error("expected HasScope(delete_repo)=false")
	}
}

func TestDetectTokenCapabilities_ZeroScopeClassicPATDoesNotBypassPreScreening(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/user", func(w http.ResponseWriter, _ *http.Request) {
		// Present but empty X-OAuth-Scopes header: classic PAT with zero scopes!
		w.Header().Set("X-OAuth-Scopes", "")
		mustWriteJSON(t, w, &github.User{
			Login: new("scopeless"),
			Plan:  &github.Plan{Name: new("pro")},
		})
	})

	client := newTestClient(t, mux)
	caps, err := DetectTokenCapabilities(context.Background(), client, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if caps.IsFineGrained {
		t.Fatal("zero-scope classic PAT was misclassified as fine-grained")
	}
	if caps.HasScope("repo") {
		t.Fatal("zero-scope classic PAT must not report HasScope(repo)=true")
	}
}

func TestDetectTokenCapabilities_FineGrained(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/user", func(w http.ResponseWriter, _ *http.Request) {
		mustWriteJSON(t, w, &github.User{
			Login: new("fguser"),
			Plan:  &github.Plan{Name: new("free")},
		})
	})

	client := newTestClient(t, mux)
	caps, err := DetectTokenCapabilities(context.Background(), client, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !caps.IsFineGrained {
		t.Error("expected fine-grained PAT when X-OAuth-Scopes header is absent")
	}
	if !caps.HasScope("anything") {
		t.Error("expected HasScope=true for fine-grained PAT")
	}
	if caps.IsPro {
		t.Error("expected IsPro=false for free plan")
	}
}

func TestRepoSnapshot_DeduplicatesConcurrentReads(t *testing.T) {
	var repoHits, protHits, rulesHits atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/o/r", func(w http.ResponseWriter, _ *http.Request) {
		repoHits.Add(1)
		mustWriteJSON(t, w, &github.Repository{
			DeleteBranchOnMerge: new(true),
			SecurityAndAnalysis: &github.SecurityAndAnalysis{
				SecretScanning:               &github.SecretScanning{Status: new("enabled")},
				SecretScanningPushProtection: &github.SecretScanningPushProtection{Status: new("enabled")},
			},
		})
	})
	mux.HandleFunc("/repos/o/r/branches/main/protection", func(w http.ResponseWriter, _ *http.Request) {
		protHits.Add(1)
		mustWriteJSON(t, w, &github.Protection{
			RequiredSignatures:             &github.SignaturesProtectedBranch{Enabled: new(true)},
			EnforceAdmins:                  &github.AdminEnforcement{Enabled: true},
			AllowForcePushes:               &github.AllowForcePushes{Enabled: false},
			AllowDeletions:                 &github.AllowDeletions{Enabled: false},
			RequiredConversationResolution: &github.RequiredConversationResolution{Enabled: true},
			RequiredPullRequestReviews: &github.PullRequestReviewsEnforcement{
				RequiredApprovingReviewCount: 2,
				DismissStaleReviews:          true,
				RequireCodeOwnerReviews:      true,
			},
			RequiredStatusChecks: &github.RequiredStatusChecks{
				Strict: true,
				Checks: &[]*github.RequiredStatusCheck{{Context: "ci/test"}},
			},
		})
	})
	mux.HandleFunc("/repos/o/r/rules/branches/main", func(w http.ResponseWriter, _ *http.Request) {
		rulesHits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	})

	client := newTestClient(t, mux)
	caps := &TokenCapabilities{Login: "u", Scopes: []string{"repo"}}
	reg := NewSecuritySettingsRegistry(&nopLogger{}, caps)
	reg.RegisterSetting("branch_protection", NewBranchProtectionManager())
	reg.RegisterSetting("signed_commits", NewSignedCommitsManager())
	reg.RegisterSetting("require_pr_reviews", NewRequirePRReviewsManager())
	reg.RegisterSetting("dismiss_stale_reviews", NewDismissStaleReviewsManager())
	reg.RegisterSetting("conversation_resolution", NewConversationResolutionManager())
	reg.RegisterSetting("require_status_checks", NewRequireStatusChecksManager())
	reg.RegisterSetting("enforce_admins", NewEnforceAdminsManager())
	reg.RegisterSetting("force_push_protection", NewForcePushProtectionManager())
	reg.RegisterSetting("branch_deletion_protection", NewBranchDeletionProtectionManager())
	reg.RegisterSetting("delete_branch_on_merge", NewDeleteBranchOnMergeManager())
	reg.RegisterSetting("secret_scanning", NewSecretScanningManager())
	reg.RegisterSetting("secret_scanning_push_protection", NewSecretScanningPushProtectionManager())

	info := &RepoInfo{DefaultBranch: "main", IsPrivate: false}
	cfg := Config{Owner: "o", Name: "r", MinReviewers: 2, RequireCodeOwners: true, RequiredChecks: []string{"ci/test"}}

	results := reg.AssessAll(context.Background(), client, cfg, info)
	for _, r := range results {
		if r.Status != StatusPass {
			t.Errorf("check %s = %s (%s), want PASS", r.Name, r.Status, r.Detail)
		}
	}
	if got := repoHits.Load(); got != 1 {
		t.Errorf("GET /repos/o/r called %d times, want 1", got)
	}
	if got := protHits.Load(); got != 1 {
		t.Errorf("GET /protection called %d times, want 1", got)
	}
}

func TestAssessAll_RulesetSatisfiesBranchProtectionChecks(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/o/r/branches/main/protection", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/repos/o/r/rules/branches/main", func(w http.ResponseWriter, _ *http.Request) {
		// Aggregated branch rules array JSON payload per GitHub REST API.
		raw := `[
			{"type": "deletion", "ruleset_id": 10},
			{"type": "non_fast_forward", "ruleset_id": 10},
			{"type": "required_signatures", "ruleset_id": 10},
			{"type": "pull_request", "ruleset_id": 10, "parameters": {
				"required_approving_review_count": 2,
				"dismiss_stale_reviews_on_push": true,
				"require_code_owner_review": true,
				"require_last_push_approval": false,
				"required_review_thread_resolution": true
			}},
			{"type": "required_status_checks", "ruleset_id": 10, "parameters": {
				"strict_required_status_checks_policy": true,
				"required_status_checks": [{"context": "ci/build"}]
			}}
		]`
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(raw))
	})
	mux.HandleFunc("/repos/o/r/rulesets", func(w http.ResponseWriter, _ *http.Request) {
		mustWriteJSON(t, w, []*github.RepositoryRuleset{
			{ID: new(int64(10)), Name: "main-guard", Enforcement: github.RulesetEnforcementActive},
		})
	})
	mux.HandleFunc("/repos/o/r/rulesets/10", func(w http.ResponseWriter, _ *http.Request) {
		mustWriteJSON(t, w, &github.RepositoryRuleset{
			ID:           new(int64(10)),
			Name:         "main-guard",
			Enforcement:  github.RulesetEnforcementActive,
			BypassActors: []*github.BypassActor{},
		})
	})

	client := newTestClient(t, mux)
	caps := &TokenCapabilities{Login: "u", Scopes: []string{"repo"}}
	reg := NewSecuritySettingsRegistry(&nopLogger{}, caps)
	reg.RegisterSetting("branch_protection", NewBranchProtectionManager())
	reg.RegisterSetting("signed_commits", NewSignedCommitsManager())
	reg.RegisterSetting("require_pr_reviews", NewRequirePRReviewsManager())
	reg.RegisterSetting("dismiss_stale_reviews", NewDismissStaleReviewsManager())
	reg.RegisterSetting("conversation_resolution", NewConversationResolutionManager())
	reg.RegisterSetting("require_status_checks", NewRequireStatusChecksManager())
	reg.RegisterSetting("enforce_admins", NewEnforceAdminsManager())
	reg.RegisterSetting("force_push_protection", NewForcePushProtectionManager())
	reg.RegisterSetting("branch_deletion_protection", NewBranchDeletionProtectionManager())

	info := &RepoInfo{DefaultBranch: "main"}
	cfg := Config{Owner: "o", Name: "r", MinReviewers: 2, RequireCodeOwners: true, RequiredChecks: []string{"ci/build"}}

	results := reg.AssessAll(context.Background(), client, cfg, info)
	for _, res := range results {
		if res.Status != StatusPass {
			t.Errorf("ruleset check %s = %s (%s), want PASS", res.Name, res.Status, res.Detail)
		}
	}
}

func TestAvailabilityAndScopeGating(t *testing.T) {
	client := newTestClient(t, http.NewServeMux())

	t.Run("insufficient_scopes_skips", func(t *testing.T) {
		caps := &TokenCapabilities{Login: "u", Scopes: []string{}}
		reg := NewSecuritySettingsRegistry(&nopLogger{}, caps)
		reg.RegisterSetting("signed_commits", NewSignedCommitsManager())

		res := reg.AssessAll(context.Background(), client, Config{Owner: "o", Name: "r"}, &RepoInfo{DefaultBranch: "main"})
		if res[0].Status != StatusSkipped {
			t.Fatalf("got %s, want SKIP", res[0].Status)
		}
	})

	t.Run("private_free_skips_branch_protection", func(t *testing.T) {
		caps := &TokenCapabilities{Login: "u", Scopes: []string{"repo"}}
		reg := NewSecuritySettingsRegistry(&nopLogger{}, caps)
		reg.RegisterSetting("branch_protection", NewBranchProtectionManager())

		info := &RepoInfo{DefaultBranch: "main", IsPrivate: true, PlanName: "free"}
		res := reg.AssessAll(context.Background(), client, Config{Owner: "o", Name: "r"}, info)
		if res[0].Status != StatusSkipped {
			t.Fatalf("got %s (%s), want SKIP", res[0].Status, res[0].Detail)
		}
	})

	t.Run("private_repo_skips_public_only_private_vuln_reporting", func(t *testing.T) {
		caps := &TokenCapabilities{Login: "u", Scopes: []string{"repo"}}
		reg := NewSecuritySettingsRegistry(&nopLogger{}, caps)
		reg.RegisterSetting("private_vulnerability_reporting", NewPrivateVulnReportingManager())

		// Even on Enterprise, private vulnerability reporting is public-repo-only.
		info := &RepoInfo{DefaultBranch: "main", IsPrivate: true, IsEnterprise: true}
		res := reg.AssessAll(context.Background(), client, Config{Owner: "o", Name: "r"}, info)
		if res[0].Status != StatusSkipped {
			t.Fatalf("got %s (%s), want SKIP", res[0].Status, res[0].Detail)
		}
	})

	t.Run("private_non_ghas_skips_secret_and_code_scanning", func(t *testing.T) {
		caps := &TokenCapabilities{Login: "u", Scopes: []string{"repo"}}
		reg := NewSecuritySettingsRegistry(&nopLogger{}, caps)
		reg.RegisterSetting("secret_scanning", NewSecretScanningManager())
		reg.RegisterSetting("code_scanning_default_setup", NewCodeScanningDefaultSetupManager())

		info := &RepoInfo{DefaultBranch: "main", IsPrivate: true, IsEnterprise: false, HasGHAS: false}
		res := reg.AssessAll(context.Background(), client, Config{Owner: "o", Name: "r"}, info)
		for _, r := range res {
			if r.Status != StatusSkipped {
				t.Errorf("%s = %s, want SKIP", r.Name, r.Status)
			}
		}
	})

	t.Run("api_500_surfaces_status_error_across_checks", func(t *testing.T) {
		errMux := http.NewServeMux()
		errMux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		})
		errClient := newTestClient(t, errMux)
		reg := newFullRegistry()

		res := reg.AssessAll(context.Background(), errClient, Config{Owner: "o", Name: "r"}, &RepoInfo{DefaultBranch: "main", IsPrivate: false})
		for _, r := range res {
			if r.Status != StatusError {
				t.Errorf("%s = %s (%s), want ERROR on HTTP 500", r.Name, r.Status, r.Detail)
			}
		}
	})
}

func TestEnumStringersAndJSONMarshaling(t *testing.T) {
	severities := []struct {
		s    Severity
		want string
	}{
		{SeverityCritical, "CRITICAL"},
		{SeverityHigh, "HIGH"},
		{SeverityMedium, "MEDIUM"},
		{SeverityLow, "LOW"},
		{Severity(99), "UNKNOWN"},
	}
	for _, tc := range severities {
		if tc.s.String() != tc.want {
			t.Errorf("Severity(%d).String() = %q, want %q", tc.s, tc.s.String(), tc.want)
		}
		b, err := json.Marshal(tc.s)
		if err != nil || string(b) != `"`+tc.want+`"` {
			t.Errorf("Marshal(%v) = %s, %v", tc.s, b, err)
		}
	}

	statuses := []struct {
		s    AssessmentStatus
		want string
	}{
		{StatusPass, "PASS"},
		{StatusFail, "FAIL"},
		{StatusError, "ERROR"},
		{StatusSkipped, "SKIP"},
		{AssessmentStatus(99), "UNKNOWN"},
	}
	for _, tc := range statuses {
		if tc.s.String() != tc.want {
			t.Errorf("Status(%d).String() = %q, want %q", tc.s, tc.s.String(), tc.want)
		}
		b, err := json.Marshal(tc.s)
		if err != nil || string(b) != `"`+tc.want+`"` {
			t.Errorf("Marshal(%v) = %s, %v", tc.s, b, err)
		}
	}

	if SecurityTypeBranchProtection.String() != "Branch Protection" ||
		SecurityTypeRuleset.String() != "Ruleset" ||
		SecurityTypeRepoSetting.String() != "Repository Setting" ||
		SecurityTypeSecurityFeature.String() != "Security Feature" ||
		SecuritySettingType(99).String() != "Unknown" {
		t.Error("unexpected SecuritySettingType.String()")
	}

	if VisibilityAny.String() != "Any" ||
		VisibilityPublicOnly.String() != "Public Only" ||
		VisibilityPrivateOnly.String() != "Private Only" ||
		SecuritySettingVisibility(99).String() != "Unknown" {
		t.Error("unexpected SecuritySettingVisibility.String()")
	}

	if PlanAny.String() != "Any" ||
		PlanFree.String() != "Free" ||
		PlanTeam.String() != "Team" ||
		PlanPro.String() != "Pro" ||
		PlanEnterprise.String() != "Enterprise" ||
		SecuritySettingPlan(99).String() != "Unknown" {
		t.Error("unexpected SecuritySettingPlan.String()")
	}

	var sev Severity
	if err := json.Unmarshal([]byte(`"high"`), &sev); err != nil || sev != SeverityHigh {
		t.Fatalf("Severity.UnmarshalJSON(high) = %v, %v", sev, err)
	}
	for _, bad := range []string{`"BOGUS"`, `123`, `{}`} {
		if err := json.Unmarshal([]byte(bad), &sev); err == nil {
			t.Errorf("Severity.UnmarshalJSON(%s) expected error", bad)
		}
	}

	var st AssessmentStatus
	if err := json.Unmarshal([]byte(`"skip"`), &st); err != nil || st != StatusSkipped {
		t.Fatalf("AssessmentStatus.UnmarshalJSON(skip) = %v, %v", st, err)
	}
	for _, bad := range []string{`"BOGUS"`, `123`, `{}`} {
		if err := json.Unmarshal([]byte(bad), &st); err == nil {
			t.Errorf("AssessmentStatus.UnmarshalJSON(%s) expected error", bad)
		}
	}
}

func TestDetectTokenCapabilities_GitHubApp403ScopeBoundariesAndOrgFreePlan(t *testing.T) {
	t.Run("github_app_403_on_user_succeeds_and_enriches_org", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/user", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
		})
		mux.HandleFunc("/orgs/acme", func(w http.ResponseWriter, _ *http.Request) {
			mustWriteJSON(t, w, &github.Organization{
				Login: new("acme"),
				Plan:  &github.Plan{Name: new("team")},
			})
		})

		client := newTestClient(t, mux)
		caps, err := DetectTokenCapabilities(context.Background(), client, "acme")
		if err != nil {
			t.Fatalf("unexpected error on GitHub App 403: %v", err)
		}
		if caps.Login != "github-app[bot]" || !caps.IsFineGrained || !caps.IsPro || caps.OrgPlan != "team" {
			t.Fatalf("unexpected GitHub App capabilities: %+v", caps)
		}
	})

	t.Run("personal_pro_user_on_free_org_resets_is_pro", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/user", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-OAuth-Scopes", "repo, read:org")
			mustWriteJSON(t, w, &github.User{
				Login: new("pro-dev"),
				Plan:  &github.Plan{Name: new("pro")},
			})
		})
		mux.HandleFunc("/orgs/free-org", func(w http.ResponseWriter, _ *http.Request) {
			mustWriteJSON(t, w, &github.Organization{
				Login: new("free-org"),
				Plan:  &github.Plan{Name: new("free")},
			})
		})

		client := newTestClient(t, mux)
		caps, err := DetectTokenCapabilities(context.Background(), client, "free-org")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if caps.IsPro || caps.IsEnterprise || caps.OrgPlan != "free" {
			t.Fatalf("expected IsPro=false on free org, got %+v", caps)
		}
		if caps.HasScope("report:read") {
			t.Error("HasScope(report:read) must not match repo prefix")
		}
		if !caps.HasScope("repo:status") || !caps.HasScope("repo_deployment") {
			t.Error("expected repo:status and repo_deployment to match repo parent scope")
		}
	})
}

func TestEnforceAdmins_FailClosedAndSplitBrainScenarios(t *testing.T) {
	rulesPayload := `[{"type": "deletion", "ruleset_id": 10}]`

	t.Run("redacted_nil_bypass_actors_skips_instead_of_false_pass", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/repos/o/r/branches/main/protection", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})
		mux.HandleFunc("/repos/o/r/rules/branches/main", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(rulesPayload))
		})
		mux.HandleFunc("/repos/o/r/rulesets/10", func(w http.ResponseWriter, _ *http.Request) {
			// Simulate read-only viewer where GitHub omits "bypass_actors" key.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":10,"name":"main-guard","enforcement":"active"}`))
		})

		client := newTestClient(t, mux)
		reg := NewSecuritySettingsRegistry(&nopLogger{}, &TokenCapabilities{IsFineGrained: true})
		reg.RegisterSetting("enforce_admins", NewEnforceAdminsManager())

		res := reg.AssessAll(context.Background(), client, Config{Owner: "o", Name: "r"}, &RepoInfo{DefaultBranch: "main"})
		if res[0].Status != StatusSkipped {
			t.Fatalf("got %s (%s), want SKIP when bypass_actors is redacted", res[0].Status, res[0].Detail)
		}
	})

	t.Run("ruleset_403_skips_and_500_errors", func(t *testing.T) {
		for _, tc := range []struct {
			code int
			want AssessmentStatus
		}{
			{http.StatusForbidden, StatusSkipped},
			{http.StatusInternalServerError, StatusError},
		} {
			mux := http.NewServeMux()
			mux.HandleFunc("/repos/o/r/branches/main/protection", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNotFound)
			})
			mux.HandleFunc("/repos/o/r/rules/branches/main", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(rulesPayload))
			})
			mux.HandleFunc("/repos/o/r/rulesets/10", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.code)
			})

			client := newTestClient(t, mux)
			reg := NewSecuritySettingsRegistry(&nopLogger{}, &TokenCapabilities{IsFineGrained: true})
			reg.RegisterSetting("enforce_admins", NewEnforceAdminsManager())

			res := reg.AssessAll(context.Background(), client, Config{Owner: "o", Name: "r"}, &RepoInfo{DefaultBranch: "main"})
			if res[0].Status != tc.want {
				t.Errorf("HTTP %d: got %s (%s), want %s", tc.code, res[0].Status, res[0].Detail, tc.want)
			}
		}
	})

	t.Run("bypass_mode_never_passes_while_pull_request_or_split_brain_fails", func(t *testing.T) {
		mux := http.NewServeMux()
		classicEnforce := true
		bypassMode := github.BypassModeNever
		var tagRulesetQueried atomic.Bool

		mux.HandleFunc("/repos/o/r/branches/main/protection", func(w http.ResponseWriter, _ *http.Request) {
			mustWriteJSON(t, w, &github.Protection{
				EnforceAdmins: &github.AdminEnforcement{Enabled: classicEnforce},
			})
		})
		mux.HandleFunc("/repos/o/r/rules/branches/main", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(rulesPayload))
		})
		mux.HandleFunc("/repos/o/r/rulesets/10", func(w http.ResponseWriter, _ *http.Request) {
			mustWriteJSON(t, w, &github.RepositoryRuleset{
				ID:          new(int64(10)),
				Name:        "main-guard",
				Enforcement: github.RulesetEnforcementActive,
				BypassActors: []*github.BypassActor{
					{ActorID: new(int64(1)), BypassMode: new(bypassMode)},
				},
			})
		})
		mux.HandleFunc("/repos/o/r/rulesets/999", func(w http.ResponseWriter, _ *http.Request) {
			tagRulesetQueried.Store(true)
			w.WriteHeader(http.StatusInternalServerError)
		})

		client := newTestClient(t, mux)
		mgr := NewEnforceAdminsManager()
		cfg := Config{Owner: "o", Name: "r"}

		// 1. Classic EnforceAdmins=true + BypassModeNever -> PASS (unrelated ruleset 999 never queried).
		v1 := mgr.GetValue(context.Background(), client, cfg, &RepoInfo{DefaultBranch: "main"})
		if !v1.Enabled || tagRulesetQueried.Load() {
			t.Fatalf("expected PASS with BypassModeNever, got %+v (tagQueried=%v)", v1, tagRulesetQueried.Load())
		}

		// 2. Split-brain: Classic EnforceAdmins=false + zero-bypass ruleset -> FAIL!
		classicEnforce = false
		v2 := mgr.GetValue(context.Background(), client, cfg, &RepoInfo{DefaultBranch: "main"})
		if v2.Enabled {
			t.Fatalf("expected FAIL when classic EnforceAdmins=false, got %+v", v2)
		}

		// 3. Split-brain: Classic EnforceAdmins=true + BypassModePullRequest ruleset -> FAIL & Enable errors!
		classicEnforce = true
		bypassMode = github.BypassModePullRequest
		v3 := mgr.GetValue(context.Background(), client, cfg, &RepoInfo{DefaultBranch: "main"})
		if v3.Enabled {
			t.Fatalf("expected FAIL when ruleset has BypassModePullRequest, got %+v", v3)
		}
		if err := mgr.Enable(context.Background(), client, cfg, &RepoInfo{DefaultBranch: "main"}); err == nil {
			t.Fatal("expected Enable error when governing ruleset has active bypass actors")
		}
	})
}

func TestMultiRulesetUnionPaginationAnd502Propagation(t *testing.T) {
	t.Run("multi_ruleset_union_and_pagination_satisfy_checks", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/repos/o/r/branches/main/protection", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})
		mux.HandleFunc("/repos/o/r/rules/branches/main", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("page") == "2" {
				_, _ = w.Write([]byte(`[
					{"type": "required_status_checks", "ruleset_id": 11, "parameters": {
						"strict_required_status_checks_policy": true,
						"required_status_checks": [{"context": "ci/lint"}]
					}},
					{"type": "pull_request", "ruleset_id": 11, "parameters": {
						"required_approving_review_count": 0,
						"require_code_owner_review": true
					}}
				]`))
				return
			}
			w.Header().Set("Link", `<https://api.github.com/repos/o/r/rules/branches/main?page=2>; rel="next"`)
			_, _ = w.Write([]byte(`[
				{"type": "required_status_checks", "ruleset_id": 10, "parameters": {
					"strict_required_status_checks_policy": false,
					"required_status_checks": [{"context": "ci/build"}]
				}},
				{"type": "pull_request", "ruleset_id": 10, "parameters": {
					"required_approving_review_count": 2,
					"require_code_owner_review": false
				}}
			]`))
		})

		client := newTestClient(t, mux)
		reg := NewSecuritySettingsRegistry(&nopLogger{}, &TokenCapabilities{IsFineGrained: true})
		reg.RegisterSetting("require_status_checks", NewRequireStatusChecksManager())
		reg.RegisterSetting("require_pr_reviews", NewRequirePRReviewsManager())

		cfg := Config{
			Owner:             "o",
			Name:              "r",
			MinReviewers:      2,
			RequireCodeOwners: true,
			RequiredChecks:    []string{"ci/build", "ci/lint"},
		}
		res := reg.AssessAll(context.Background(), client, cfg, &RepoInfo{DefaultBranch: "main"})
		for _, r := range res {
			if r.Status != StatusPass {
				t.Errorf("%s = %s (%s), want PASS", r.Name, r.Status, r.Detail)
			}
		}
	})

	t.Run("branch_rules_502_propagates_as_error_not_fail", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/repos/o/r/branches/main/protection", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})
		mux.HandleFunc("/repos/o/r/rules/branches/main", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		})

		client := newTestClient(t, mux)
		reg := NewSecuritySettingsRegistry(&nopLogger{}, &TokenCapabilities{IsFineGrained: true})
		reg.RegisterSetting("branch_protection", NewBranchProtectionManager())
		reg.RegisterSetting("signed_commits", NewSignedCommitsManager())
		reg.RegisterSetting("require_pr_reviews", NewRequirePRReviewsManager())
		reg.RegisterSetting("dismiss_stale_reviews", NewDismissStaleReviewsManager())
		reg.RegisterSetting("conversation_resolution", NewConversationResolutionManager())
		reg.RegisterSetting("require_status_checks", NewRequireStatusChecksManager())
		reg.RegisterSetting("enforce_admins", NewEnforceAdminsManager())
		reg.RegisterSetting("force_push_protection", NewForcePushProtectionManager())
		reg.RegisterSetting("branch_deletion_protection", NewBranchDeletionProtectionManager())

		res := reg.AssessAll(context.Background(), client, Config{Owner: "o", Name: "r"}, &RepoInfo{DefaultBranch: "main"})
		for _, r := range res {
			if r.Status != StatusError {
				t.Errorf("%s = %s (%s), want ERROR on GetBranchRules 502", r.Name, r.Status, r.Detail)
			}
		}
	})
}

func TestEmptyDefaultBranchContextPoisoningAndActionsDisabled(t *testing.T) {
	t.Run("empty_default_branch_and_nil_repo_info_skip_cleanly", func(t *testing.T) {
		var hit atomic.Bool
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
			hit.Store(true)
			w.WriteHeader(http.StatusInternalServerError)
		})
		client := newTestClient(t, mux)
		reg := NewSecuritySettingsRegistry(&nopLogger{}, &TokenCapabilities{IsFineGrained: true})
		reg.RegisterSetting("branch_protection", NewBranchProtectionManager())

		for _, info := range []*RepoInfo{nil, {DefaultBranch: "   "}} {
			res := reg.AssessAll(context.Background(), client, Config{Owner: "o", Name: "r"}, info)
			if res[0].Status != StatusSkipped || hit.Load() {
				t.Fatalf("got %s (%s), hit=%v; want SKIP with 0 HTTP calls", res[0].Status, res[0].Detail, hit.Load())
			}
		}
	})

	t.Run("cancelled_caller_context_does_not_poison_snapshot", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/repos/o/r", func(w http.ResponseWriter, _ *http.Request) {
			mustWriteJSON(t, w, &github.Repository{DeleteBranchOnMerge: new(true)})
		})
		client := newTestClient(t, mux)
		snap := NewRepoSnapshot(nil)

		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := snap.GetRepo(canceledCtx, client, "o", "r"); err == nil {
			t.Fatal("expected canceled context error")
		}
		repo, err := snap.GetRepo(context.Background(), client, "o", "r")
		if err != nil || !repo.GetDeleteBranchOnMerge() {
			t.Fatalf("snapshot poisoned by canceled context: repo=%+v err=%v", repo, err)
		}
	})

	t.Run("actions_disabled_404_skips_instead_of_failing", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/repos/o/r/actions/permissions/workflow", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})
		client := newTestClient(t, mux)
		reg := NewSecuritySettingsRegistry(&nopLogger{}, &TokenCapabilities{IsFineGrained: true})
		reg.RegisterSetting("actions_workflow_permissions", NewActionsWorkflowPermissionsManager())

		res := reg.AssessAll(context.Background(), client, Config{Owner: "o", Name: "r"}, &RepoInfo{DefaultBranch: "main"})
		if res[0].Status != StatusSkipped {
			t.Fatalf("got %s (%s), want SKIP when Actions endpoint returns 404", res[0].Status, res[0].Detail)
		}
	})
}

type nopLogger struct{}

func (l *nopLogger) Debug(string, ...any) {}
func (l *nopLogger) Info(string, ...any)  {}
func (l *nopLogger) Warn(string, ...any)  {}
func (l *nopLogger) Error(string, ...any) {}
