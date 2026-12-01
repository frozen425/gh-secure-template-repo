package settings

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"
)

// fakeGitHubState simulates real GitHub REST API state transitions (including
// full replacement PUT /protection, non-omitempty PATCH /required_pull_request_reviews,
// and async 202 Accepted CodeQL provisioning) to prove --apply converges cleanly
// without clobbering existing policies.
type fakeGitHubState struct {
	mu                      sync.Mutex
	deleteBranchOnMerge     bool
	secretScanning          string
	pushProtection          string
	vulnAlerts              bool
	autoSecurityFixes       bool
	privateVulnReporting    bool
	workflowDefaultPerm     string
	workflowCanApprove      bool
	codeScanningState       string
	codeScanningTargetState string
	codeScanningPendingGETs int
	codeScanning202Once     bool
	partialRulesetActive    bool
	protection              *github.Protection
}

func newUnprotectedFakeGitHub() *fakeGitHubState {
	return &fakeGitHubState{
		secretScanning:      "disabled",
		pushProtection:      "disabled",
		workflowDefaultPerm: "write",
		workflowCanApprove:  true,
		codeScanningState:   "not-configured",
		codeScanning202Once: true,
	}
}

func (s *fakeGitHubState) handler(t *testing.T) http.Handler {
	t.Helper()
	mux := http.NewServeMux()

	mux.HandleFunc("/repos/o/r", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()

		switch r.Method {
		case http.MethodGet:
			mustWriteJSON(t, w, &github.Repository{
				Owner:               &github.User{Login: new("o"), Type: new("User")},
				Name:                new("r"),
				DefaultBranch:       new("main"),
				DeleteBranchOnMerge: new(s.deleteBranchOnMerge),
				SecurityAndAnalysis: &github.SecurityAndAnalysis{
					SecretScanning:               &github.SecretScanning{Status: new(s.secretScanning)},
					SecretScanningPushProtection: &github.SecretScanningPushProtection{Status: new(s.pushProtection)},
				},
			})
		case http.MethodPatch:
			var patch github.Repository
			if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
				t.Fatalf("decode repo patch: %v", err)
			}
			if patch.DeleteBranchOnMerge != nil {
				s.deleteBranchOnMerge = *patch.DeleteBranchOnMerge
			}
			if sa := patch.GetSecurityAndAnalysis(); sa != nil {
				if sa.GetSecretScanning() != nil {
					s.secretScanning = sa.GetSecretScanning().GetStatus()
				}
				if sa.GetSecretScanningPushProtection() != nil {
					s.pushProtection = sa.GetSecretScanningPushProtection().GetStatus()
				}
			}
			mustWriteJSON(t, w, &github.Repository{DeleteBranchOnMerge: new(s.deleteBranchOnMerge)})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/repos/o/r/rules/branches/main", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		partial := s.partialRulesetActive
		s.mu.Unlock()
		if !partial {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"type": "deletion", "ruleset_id": 42},
			{"type": "non_fast_forward", "ruleset_id": 42}
		]`))
	})

	mux.HandleFunc("/repos/o/r/rulesets/42", func(w http.ResponseWriter, _ *http.Request) {
		mustWriteJSON(t, w, &github.RepositoryRuleset{
			ID:           new(int64(42)),
			Name:         "partial-main-ruleset",
			Enforcement:  github.RulesetEnforcementActive,
			BypassActors: []*github.BypassActor{},
		})
	})

	mux.HandleFunc("/repos/o/r/branches/main/protection", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()

		switch r.Method {
		case http.MethodGet:
			if s.protection == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			mustWriteJSON(t, w, s.protection)
		case http.MethodPut:
			var req github.ProtectionRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode ProtectionRequest: %v", err)
			}
			// Full-replacement semantics matching GitHub's PUT /protection!
			var prevSigs *github.SignaturesProtectedBranch
			if s.protection != nil {
				prevSigs = s.protection.RequiredSignatures
			}
			next := &github.Protection{
				EnforceAdmins:                  &github.AdminEnforcement{Enabled: req.EnforceAdmins},
				RequireLinearHistory:           &github.RequireLinearHistory{Enabled: req.GetRequireLinearHistory()},
				AllowForcePushes:               &github.AllowForcePushes{Enabled: req.GetAllowForcePushes()},
				AllowDeletions:                 &github.AllowDeletions{Enabled: req.GetAllowDeletions()},
				RequiredConversationResolution: &github.RequiredConversationResolution{Enabled: req.GetRequiredConversationResolution()},
				BlockCreations:                 &github.BlockCreations{Enabled: new(req.GetBlockCreations())},
				LockBranch:                     &github.LockBranch{Enabled: new(req.GetLockBranch())},
				AllowForkSyncing:               &github.AllowForkSyncing{Enabled: new(req.GetAllowForkSyncing())},
				RequiredSignatures:             prevSigs,
				RequiredStatusChecks:           req.RequiredStatusChecks,
			}
			if req.Restrictions != nil {
				var users []*github.User
				for _, u := range req.Restrictions.Users {
					users = append(users, &github.User{Login: new(u)})
				}
				var teams []*github.Team
				for _, tm := range req.Restrictions.Teams {
					teams = append(teams, &github.Team{Slug: new(tm)})
				}
				var apps []*github.App
				for _, a := range req.Restrictions.Apps {
					apps = append(apps, &github.App{Slug: new(a)})
				}
				next.Restrictions = &github.BranchRestrictions{Users: users, Teams: teams, Apps: apps}
			}
			if pr := req.RequiredPullRequestReviews; pr != nil {
				enf := &github.PullRequestReviewsEnforcement{
					RequiredApprovingReviewCount: pr.RequiredApprovingReviewCount,
					DismissStaleReviews:          pr.DismissStaleReviews,
					RequireCodeOwnerReviews:      pr.RequireCodeOwnerReviews,
					RequireLastPushApproval:      pr.GetRequireLastPushApproval(),
				}
				if dr := pr.DismissalRestrictionsRequest; dr != nil {
					enf.DismissalRestrictions = &github.DismissalRestrictions{}
					for _, u := range dr.GetUsers() {
						enf.DismissalRestrictions.Users = append(enf.DismissalRestrictions.Users, &github.User{Login: new(u)})
					}
					for _, tm := range dr.GetTeams() {
						enf.DismissalRestrictions.Teams = append(enf.DismissalRestrictions.Teams, &github.Team{Slug: new(tm)})
					}
					for _, a := range dr.GetApps() {
						enf.DismissalRestrictions.Apps = append(enf.DismissalRestrictions.Apps, &github.App{Slug: new(a)})
					}
				}
				if bp := pr.BypassPullRequestAllowancesRequest; bp != nil {
					enf.BypassPullRequestAllowances = &github.BypassPullRequestAllowances{}
					for _, u := range bp.Users {
						enf.BypassPullRequestAllowances.Users = append(enf.BypassPullRequestAllowances.Users, &github.User{Login: new(u)})
					}
					for _, tm := range bp.Teams {
						enf.BypassPullRequestAllowances.Teams = append(enf.BypassPullRequestAllowances.Teams, &github.Team{Slug: new(tm)})
					}
					for _, a := range bp.Apps {
						enf.BypassPullRequestAllowances.Apps = append(enf.BypassPullRequestAllowances.Apps, &github.App{Slug: new(a)})
					}
				}
				next.RequiredPullRequestReviews = enf
			}
			s.protection = next
			mustWriteJSON(t, w, s.protection)
		case http.MethodDelete:
			s.protection = nil
			w.WriteHeader(http.StatusNoContent)
		}
	})

	mux.HandleFunc("/repos/o/r/branches/main/protection/required_signatures", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.protection == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodPost:
			s.protection.RequiredSignatures = &github.SignaturesProtectedBranch{Enabled: new(true)}
			mustWriteJSON(t, w, s.protection.RequiredSignatures)
		case http.MethodDelete:
			s.protection.RequiredSignatures = &github.SignaturesProtectedBranch{Enabled: new(false)}
			w.WriteHeader(http.StatusNoContent)
		}
	})

	mux.HandleFunc("/repos/o/r/branches/main/protection/required_pull_request_reviews", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.protection == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodGet:
			if s.protection.RequiredPullRequestReviews == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			mustWriteJSON(t, w, s.protection.RequiredPullRequestReviews)
		case http.MethodPatch:
			var upd github.PullRequestReviewsEnforcementUpdate
			if err := json.NewDecoder(r.Body).Decode(&upd); err != nil {
				t.Fatalf("decode PullRequestReviewsEnforcementUpdate: %v", err)
			}
			// Crucial GitHub fidelity: RequiredApprovingReviewCount is ALWAYS present in JSON!
			enf := &github.PullRequestReviewsEnforcement{
				RequiredApprovingReviewCount: upd.RequiredApprovingReviewCount,
				DismissStaleReviews:          upd.GetDismissStaleReviews(),
				RequireCodeOwnerReviews:      upd.GetRequireCodeOwnerReviews(),
				RequireLastPushApproval:      upd.GetRequireLastPushApproval(),
			}
			if dr := upd.DismissalRestrictionsRequest; dr != nil {
				enf.DismissalRestrictions = &github.DismissalRestrictions{}
				for _, u := range dr.GetUsers() {
					enf.DismissalRestrictions.Users = append(enf.DismissalRestrictions.Users, &github.User{Login: new(u)})
				}
				for _, tm := range dr.GetTeams() {
					enf.DismissalRestrictions.Teams = append(enf.DismissalRestrictions.Teams, &github.Team{Slug: new(tm)})
				}
				for _, a := range dr.GetApps() {
					enf.DismissalRestrictions.Apps = append(enf.DismissalRestrictions.Apps, &github.App{Slug: new(a)})
				}
			}
			if bp := upd.BypassPullRequestAllowancesRequest; bp != nil {
				enf.BypassPullRequestAllowances = &github.BypassPullRequestAllowances{}
				for _, u := range bp.Users {
					enf.BypassPullRequestAllowances.Users = append(enf.BypassPullRequestAllowances.Users, &github.User{Login: new(u)})
				}
			}
			s.protection.RequiredPullRequestReviews = enf
			mustWriteJSON(t, w, enf)
		case http.MethodDelete:
			s.protection.RequiredPullRequestReviews = nil
			w.WriteHeader(http.StatusNoContent)
		}
	})

	mux.HandleFunc("/repos/o/r/branches/main/protection/required_status_checks", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.protection == nil || s.protection.RequiredStatusChecks == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodPatch:
			var upd github.RequiredStatusChecksRequest
			if err := json.NewDecoder(r.Body).Decode(&upd); err != nil {
				t.Fatalf("decode RequiredStatusChecksRequest: %v", err)
			}
			checks := upd.Checks
			s.protection.RequiredStatusChecks = &github.RequiredStatusChecks{
				Strict: upd.GetStrict(),
				Checks: &checks,
			}
			mustWriteJSON(t, w, s.protection.RequiredStatusChecks)
		case http.MethodDelete:
			s.protection.RequiredStatusChecks = nil
			w.WriteHeader(http.StatusNoContent)
		}
	})

	mux.HandleFunc("/repos/o/r/branches/main/protection/enforce_admins", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.protection == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodPost:
			s.protection.EnforceAdmins = &github.AdminEnforcement{Enabled: true}
			mustWriteJSON(t, w, s.protection.EnforceAdmins)
		case http.MethodDelete:
			s.protection.EnforceAdmins = &github.AdminEnforcement{Enabled: false}
			w.WriteHeader(http.StatusNoContent)
		}
	})

	mux.HandleFunc("/repos/o/r/actions/permissions/workflow", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			mustWriteJSON(t, w, &github.DefaultWorkflowPermissionRepository{
				DefaultWorkflowPermissions:   new(s.workflowDefaultPerm),
				CanApprovePullRequestReviews: new(s.workflowCanApprove),
			})
		case http.MethodPut:
			var req github.DefaultWorkflowPermissionRepository
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode workflow perms: %v", err)
			}
			if req.DefaultWorkflowPermissions != nil {
				s.workflowDefaultPerm = *req.DefaultWorkflowPermissions
			}
			if req.CanApprovePullRequestReviews != nil {
				s.workflowCanApprove = *req.CanApprovePullRequestReviews
			}
			w.WriteHeader(http.StatusNoContent)
		}
	})

	mux.HandleFunc("/repos/o/r/vulnerability-alerts", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			if s.vulnAlerts {
				w.WriteHeader(http.StatusNoContent)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
		case http.MethodPut:
			s.vulnAlerts = true
			w.WriteHeader(http.StatusNoContent)
		case http.MethodDelete:
			s.vulnAlerts = false
			w.WriteHeader(http.StatusNoContent)
		}
	})

	mux.HandleFunc("/repos/o/r/automated-security-fixes", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			mustWriteJSON(t, w, &github.AutomatedSecurityFixes{
				Enabled: new(s.autoSecurityFixes),
				Paused:  new(false),
			})
		case http.MethodPut:
			s.autoSecurityFixes = true
			w.WriteHeader(http.StatusNoContent)
		case http.MethodDelete:
			s.autoSecurityFixes = false
			w.WriteHeader(http.StatusNoContent)
		}
	})

	mux.HandleFunc("/repos/o/r/code-scanning/default-setup", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			if s.codeScanningPendingGETs > 0 {
				s.codeScanningPendingGETs--
				if s.codeScanningPendingGETs == 0 && s.codeScanningTargetState != "" {
					s.codeScanningState = s.codeScanningTargetState
					s.codeScanningTargetState = ""
				}
			}
			mustWriteJSON(t, w, &github.DefaultSetupConfiguration{
				State: new(s.codeScanningState),
			})
		case http.MethodPatch:
			var req github.UpdateDefaultSetupConfigurationOptions
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode default setup: %v", err)
			}
			if s.codeScanning202Once {
				s.codeScanning202Once = false
				// Real GitHub behavior: 202 Accepted leaves state "not-configured"
				// on immediate GET and transitions asynchronously on subsequent poll!
				s.codeScanningTargetState = req.State
				s.codeScanningPendingGETs = 2
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"run_id":123}`))
				return
			}
			s.codeScanningState = req.State
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	})

	mux.HandleFunc("/repos/o/r/private-vulnerability-reporting", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			if s.privateVulnReporting {
				_, _ = w.Write([]byte(`{"enabled":true}`))
			} else {
				_, _ = w.Write([]byte(`{"enabled":false}`))
			}
		case http.MethodPut:
			s.privateVulnReporting = true
			w.WriteHeader(http.StatusNoContent)
		case http.MethodDelete:
			s.privateVulnReporting = false
			w.WriteHeader(http.StatusNoContent)
		}
	})

	return mux
}

func newFullRegistry() *SecuritySettingsRegistry {
	caps := &TokenCapabilities{Login: "admin", Scopes: []string{"repo", "read:org"}}
	reg := NewSecuritySettingsRegistry(&nopLogger{}, caps)
	reg.RegisterSetting("branch_protection", NewBranchProtectionManager())
	reg.RegisterSetting("signed_commits", NewSignedCommitsManager())
	reg.RegisterSetting("require_pr_reviews", NewRequirePRReviewsManager())
	reg.RegisterSetting("dismiss_stale_reviews", NewDismissStaleReviewsManager())
	reg.RegisterSetting("conversation_resolution", NewConversationResolutionManager())
	reg.RegisterSetting("require_status_checks", NewRequireStatusChecksManager())
	reg.RegisterSetting("force_push_protection", NewForcePushProtectionManager())
	reg.RegisterSetting("branch_deletion_protection", NewBranchDeletionProtectionManager())
	reg.RegisterSetting("enforce_admins", NewEnforceAdminsManager())
	reg.RegisterSetting("delete_branch_on_merge", NewDeleteBranchOnMergeManager())
	reg.RegisterSetting("actions_workflow_permissions", NewActionsWorkflowPermissionsManager())
	reg.RegisterSetting("vulnerability_alerts", NewVulnerabilityAlertsManager())
	reg.RegisterSetting("dependabot_security_updates", NewDependabotSecurityUpdatesManager())
	reg.RegisterSetting("secret_scanning", NewSecretScanningManager())
	reg.RegisterSetting("secret_scanning_push_protection", NewSecretScanningPushProtectionManager())
	reg.RegisterSetting("code_scanning_default_setup", NewCodeScanningDefaultSetupManager())
	reg.RegisterSetting("private_vulnerability_reporting", NewPrivateVulnReportingManager())
	return reg
}

// TestApplyAll_EndToEndConvergenceFromZeroState verifies all 17 checks converge
// from an unprotected repository and remain PASS on a subsequent AssessAll
// (regression proof for [CRIT-01]: dismiss_stale_reviews never resets reviewers to 0).
func TestApplyAll_EndToEndConvergenceFromZeroState(t *testing.T) {
	state := newUnprotectedFakeGitHub()
	client := newTestClient(t, state.handler(t))
	reg := newFullRegistry()

	cfg := Config{
		Owner:                    "o",
		Name:                     "r",
		MinReviewers:             2,
		RequireCodeOwners:        true,
		RequiredChecks:           []string{"ci/build", "ci/lint"},
		CodeScanningPollInterval: time.Millisecond,
	}
	info := &RepoInfo{DefaultBranch: "main", IsPrivate: false}

	initial := reg.AssessAll(context.Background(), client, cfg, info)
	for _, r := range initial {
		if r.Status != StatusFail {
			t.Fatalf("initial check %s = %s (%s), want FAIL", r.Name, r.Status, r.Detail)
		}
	}

	applied := reg.ApplyAll(context.Background(), client, cfg, info)
	for _, r := range applied {
		if r.Status != StatusPass {
			t.Errorf("post-ApplyAll check %s = %s (%s), want PASS", r.Name, r.Status, r.Detail)
		}
	}

	// Re-assess independently with a brand-new RepoInfo to prove GitHub state truly converged.
	recheck := reg.AssessAll(context.Background(), client, cfg, &RepoInfo{DefaultBranch: "main", IsPrivate: false})
	for _, r := range recheck {
		if r.Status != StatusPass {
			t.Errorf("independent re-assess %s = %s (%s), want PASS", r.Name, r.Status, r.Detail)
		}
	}
}

// TestApplyAll_PreservesExistingPoliciesWithoutClobbering verifies [CRIT-01],
// [CRIT-03], [HIGH-01], and [HIGH-02]: enabling missing controls preserves
// existing push restrictions, linear history, 3-reviewer minimums, Code Owner
// reviews, bypass allowances, and existing status checks.
func TestApplyAll_PreservesExistingPoliciesWithoutClobbering(t *testing.T) {
	state := newUnprotectedFakeGitHub()
	existingChecks := []*github.RequiredStatusCheck{{Context: "security/codeql"}}
	state.protection = &github.Protection{
		EnforceAdmins:                  &github.AdminEnforcement{Enabled: true},
		RequireLinearHistory:           &github.RequireLinearHistory{Enabled: true},
		AllowForcePushes:               &github.AllowForcePushes{Enabled: true}, // failing -> triggers PUT /protection!
		AllowDeletions:                 &github.AllowDeletions{Enabled: true},   // failing -> triggers PUT /protection!
		RequiredConversationResolution: &github.RequiredConversationResolution{Enabled: false},
		BlockCreations:                 &github.BlockCreations{Enabled: new(true)},
		Restrictions: &github.BranchRestrictions{
			Users: []*github.User{{Login: new("release-bot")}},
			Teams: []*github.Team{{Slug: new("platform-eng")}},
		},
		RequiredPullRequestReviews: &github.PullRequestReviewsEnforcement{
			RequiredApprovingReviewCount: 3,     // higher than CLI default 1!
			DismissStaleReviews:          false, // failing -> triggers PATCH /required_pull_request_reviews!
			RequireCodeOwnerReviews:      true,  // already true even when CLI --require-codeowners=false!
			RequireLastPushApproval:      true,
			BypassPullRequestAllowances: &github.BypassPullRequestAllowances{
				Users: []*github.User{{Login: new("hotfix-admin")}},
			},
			DismissalRestrictions: &github.DismissalRestrictions{
				Teams: []*github.Team{{Slug: new("sec-team")}},
				Apps:  []*github.App{{Slug: new("sec-bot")}},
			},
		},
		RequiredStatusChecks: &github.RequiredStatusChecks{
			Strict: false, // failing -> triggers PATCH /required_status_checks!
			Checks: &existingChecks,
		},
	}

	client := newTestClient(t, state.handler(t))
	reg := newFullRegistry()

	// Notice MinReviewers=1 and RequireCodeOwners=false: ApplyAll MUST NOT downgrade 3->1 or turn off CodeOwners!
	cfg := Config{
		Owner:                    "o",
		Name:                     "r",
		MinReviewers:             1,
		RequireCodeOwners:        false,
		RequiredChecks:           []string{"ci/test"},
		CodeScanningPollInterval: time.Millisecond,
	}
	info := &RepoInfo{DefaultBranch: "main", IsOrg: true, IsPrivate: false}

	applied := reg.ApplyAll(context.Background(), client, cfg, info)
	for _, r := range applied {
		if r.Status != StatusPass {
			t.Fatalf("check %s = %s (%s), want PASS", r.Name, r.Status, r.Detail)
		}
	}

	p := state.protection
	if p.GetRequiredPullRequestReviews().GetRequiredApprovingReviewCount() != 3 {
		t.Errorf("RequiredApprovingReviewCount downgraded to %d, want 3", p.GetRequiredPullRequestReviews().GetRequiredApprovingReviewCount())
	}
	if !p.GetRequiredPullRequestReviews().GetRequireCodeOwnerReviews() {
		t.Error("RequireCodeOwnerReviews was clobbered to false")
	}
	if !p.GetRequiredPullRequestReviews().GetRequireLastPushApproval() {
		t.Error("RequireLastPushApproval was clobbered to false")
	}
	if len(p.GetRequiredPullRequestReviews().GetBypassPullRequestAllowances().GetUsers()) != 1 {
		t.Error("BypassPullRequestAllowances was wiped")
	}
	if len(p.GetRequiredPullRequestReviews().GetDismissalRestrictions().GetTeams()) != 1 ||
		len(p.GetRequiredPullRequestReviews().GetDismissalRestrictions().GetApps()) != 1 {
		t.Error("DismissalRestrictions teams/apps were wiped")
	}
	if !p.GetRequireLinearHistory().GetEnabled() {
		t.Error("RequireLinearHistory was clobbered to false")
	}
	if !p.GetBlockCreations().GetEnabled() {
		t.Error("BlockCreations was clobbered to false")
	}
	if len(p.GetRestrictions().GetUsers()) != 1 || len(p.GetRestrictions().GetTeams()) != 1 {
		t.Errorf("branch push Restrictions were wiped: %+v", p.GetRestrictions())
	}

	ctxMap := collectProtectionCheckContexts(p.GetRequiredStatusChecks())
	if !ctxMap["security/codeql"] || !ctxMap["ci/test"] {
		t.Errorf("status checks were not merged losslessly: %v", ctxMap)
	}
}

func TestDisableMethods_RoundTrip(t *testing.T) {
	state := newUnprotectedFakeGitHub()
	client := newTestClient(t, state.handler(t))
	reg := newFullRegistry()

	cfg := Config{Owner: "o", Name: "r", MinReviewers: 1, RequiredChecks: []string{"ci/test"}, CodeScanningPollInterval: time.Millisecond}
	info := &RepoInfo{DefaultBranch: "main", IsPrivate: false}
	_ = reg.ApplyAll(context.Background(), client, cfg, info)

	// Disable individual sub-settings before removing branch_protection last.
	order := []string{
		"signed_commits",
		"dismiss_stale_reviews",
		"conversation_resolution",
		"require_status_checks",
		"enforce_admins",
		"force_push_protection",
		"branch_deletion_protection",
		"require_pr_reviews",
		"branch_protection",
		"delete_branch_on_merge",
		"actions_workflow_permissions",
		"dependabot_security_updates",
		"vulnerability_alerts",
		"secret_scanning_push_protection",
		"secret_scanning",
		"code_scanning_default_setup",
		"private_vulnerability_reporting",
	}
	for _, name := range order {
		mgr, ok := reg.GetManager(name)
		if !ok {
			t.Fatalf("missing manager %s", name)
		}
		if err := mgr.Disable(context.Background(), client, cfg, info); err != nil {
			t.Errorf("Disable(%s) error: %v", name, err)
		}
	}

	// Second Disable pass when classic protection is already 404 must be idempotent,
	// and empty DefaultBranch must fail closed on branch-protection Disable methods.
	branchManagers := []string{
		"signed_commits",
		"dismiss_stale_reviews",
		"conversation_resolution",
		"require_status_checks",
		"enforce_admins",
		"force_push_protection",
		"branch_deletion_protection",
		"require_pr_reviews",
		"branch_protection",
	}
	for _, name := range branchManagers {
		mgr, _ := reg.GetManager(name)
		if err := mgr.Disable(context.Background(), client, cfg, info); err != nil {
			t.Errorf("idempotent 404 Disable(%s) error: %v", name, err)
		}
		if name != "dismiss_stale_reviews" {
			if err := mgr.Disable(context.Background(), client, cfg, &RepoInfo{DefaultBranch: ""}); err == nil {
				t.Errorf("Disable(%s) with empty DefaultBranch expected error", name)
			}
		}
	}

	// Verify SetSnapshot + pre-seeded NewRepoSnapshot hit memory without HTTP calls.
	seededInfo := &RepoInfo{DefaultBranch: "main", IsOrg: true, OrgPlan: "enterprise"}
	seededInfo.SetSnapshot(NewRepoSnapshot(&github.Repository{
		Owner:               &github.User{Login: new("o")},
		Name:                new("r"),
		DeleteBranchOnMerge: new(true),
	}))
	if seededInfo.EffectivePlan() != "enterprise" {
		t.Errorf("EffectivePlan = %q, want enterprise", seededInfo.EffectivePlan())
	}
	seedRepo, sErr := seededInfo.EnsureSnapshot().GetRepo(context.Background(), client, "o", "r")
	if sErr != nil || !seedRepo.GetDeleteBranchOnMerge() {
		t.Errorf("pre-seeded snapshot GetRepo = %+v, %v", seedRepo, sErr)
	}

	// Verify all isPlanGatedAPIError classifications.
	for _, msg := range []string{
		"Upgrade to GitHub Pro or make this repository public",
		"GitHub Advanced Security must be enabled for this repository",
		"GitHub Actions is disabled for this repository",
	} {
		ghErr := &github.ErrorResponse{
			Response: &http.Response{StatusCode: http.StatusForbidden},
			Message:  msg,
		}
		if _, ok := isPlanGatedAPIError(ghErr); !ok {
			t.Errorf("expected isPlanGatedAPIError(%q) = true", msg)
		}
	}
}

func TestRequireStatusChecks_FailsWhenContextsNilOrEmpty(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/o/r/branches/main/protection", func(w http.ResponseWriter, _ *http.Request) {
		// Strict=true, Contexts=nil, Checks=empty -> must FAIL [HIGH-01]!
		mustWriteJSON(t, w, &github.Protection{
			RequiredStatusChecks: &github.RequiredStatusChecks{
				Strict: true,
			},
		})
	})
	mux.HandleFunc("/repos/o/r/rules/branches/main", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	client := newTestClient(t, mux)
	mgr := NewRequireStatusChecksManager()

	// Case 1: --required-checks ci/build specified, Contexts==nil -> must FAIL!
	val := mgr.GetValue(context.Background(), client, Config{Owner: "o", Name: "r", RequiredChecks: []string{"ci/build"}}, &RepoInfo{DefaultBranch: "main"})
	if val.Enabled {
		t.Fatal("expected Enabled=false when Contexts==nil and RequiredChecks=[ci/build]")
	}

	// Case 2: Enable() with 0 existing checks and 0 --required-checks -> actionable error!
	err := mgr.Enable(context.Background(), client, Config{Owner: "o", Name: "r"}, &RepoInfo{DefaultBranch: "main"})
	if err == nil {
		t.Fatal("expected error when enabling require_status_checks with 0 contexts")
	}
}

func TestApplyAll_ExistingMinimalProtectionEnablesReviewsAndAdminsWithoutClobber(t *testing.T) {
	state := newUnprotectedFakeGitHub()
	// Branch protection already exists, but has NO PR review requirement and EnforceAdmins=false!
	state.protection = &github.Protection{
		EnforceAdmins:    &github.AdminEnforcement{Enabled: false},
		AllowForcePushes: &github.AllowForcePushes{Enabled: false},
		AllowDeletions:   &github.AllowDeletions{Enabled: false},
		RequiredStatusChecks: &github.RequiredStatusChecks{
			Strict:   true,
			Contexts: &[]string{"legacy/ci"},
		},
	}

	client := newTestClient(t, state.handler(t))
	reg := newFullRegistry()

	cfg := Config{Owner: "o", Name: "r", MinReviewers: 2, RequireCodeOwners: true, RequiredChecks: []string{"ci/new"}, CodeScanningPollInterval: time.Millisecond}
	info := &RepoInfo{DefaultBranch: "main", IsPrivate: false}

	// Verify registry.GetValue lookup works for both registered and unknown names.
	if v := reg.GetValue(context.Background(), "enforce_admins", client, cfg, info); v.Error != nil || v.Enabled {
		t.Fatalf("unexpected enforce_admins initial value: %+v", v)
	}
	if v := reg.GetValue(context.Background(), "nonexistent", client, cfg, info); v.Error == nil {
		t.Fatal("expected error for unregistered check")
	}

	applied := reg.ApplyAll(context.Background(), client, cfg, info)
	for _, r := range applied {
		if r.Status != StatusPass {
			t.Errorf("check %s = %s (%s), want PASS", r.Name, r.Status, r.Detail)
		}
	}

	// Verify both RequirePRReviews.Enable and DismissStaleReviews.Enable converged to 2 reviewers + stale dismissal!
	pr := state.protection.GetRequiredPullRequestReviews()
	if pr == nil || pr.RequiredApprovingReviewCount != 2 || !pr.DismissStaleReviews || !pr.RequireCodeOwnerReviews {
		t.Fatalf("unexpected PR review enforcement after ApplyAll: %+v", pr)
	}
	if !state.protection.GetEnforceAdmins().GetEnabled() {
		t.Fatal("expected EnforceAdmins=true")
	}
}

// TestApplyAll_PartialRulesetBootstrapsClassicProtectionAndConverges verifies [CRIT-02]:
// when a repository has a partial GitHub Ruleset on main (deletion + non_fast_forward)
// and no classic /branches/main/protection (HTTP 404), --apply bootstraps classic
// branch protection instead of hitting HTTP 404 across all sub-endpoints, and
// ensures enforce_admins is also enabled on the newly created classic protection.
func TestApplyAll_PartialRulesetBootstrapsClassicProtectionAndConverges(t *testing.T) {
	state := newUnprotectedFakeGitHub()
	state.partialRulesetActive = true

	client := newTestClient(t, state.handler(t))
	reg := newFullRegistry()

	cfg := Config{
		Owner:                    "o",
		Name:                     "r",
		MinReviewers:             2,
		RequireCodeOwners:        true,
		RequiredChecks:           []string{"ci/build"},
		CodeScanningPollInterval: time.Millisecond,
	}
	info := &RepoInfo{DefaultBranch: "main", IsPrivate: false}

	initial := reg.AssessAll(context.Background(), client, cfg, info)
	statusByName := make(map[string]AssessmentStatus, len(initial))
	for _, r := range initial {
		statusByName[r.Name] = r.Status
	}
	if statusByName["branch_protection"] != StatusPass {
		t.Fatalf("expected initial branch_protection PASS via partial ruleset, got %s", statusByName["branch_protection"])
	}
	if statusByName["signed_commits"] != StatusFail || statusByName["require_pr_reviews"] != StatusFail {
		t.Fatalf("expected missing sub-rules to FAIL initially, got %+v", statusByName)
	}

	applied := reg.ApplyAll(context.Background(), client, cfg, info)
	for _, r := range applied {
		if r.Status != StatusPass {
			t.Errorf("partial-ruleset ApplyAll %s = %s (%s), want PASS", r.Name, r.Status, r.Detail)
		}
	}
	if state.protection == nil || !state.protection.GetEnforceAdmins().GetEnabled() {
		t.Fatalf("expected classic protection with EnforceAdmins=true after partial-ruleset convergence, got %+v", state.protection)
	}
}

func TestPersonalRepoRestrictionStrippingDisableNoOpAndAsyncTimeout(t *testing.T) {
	t.Run("personal_repo_strips_org_only_restrictions_and_dismiss_disable_is_noop_on_404", func(t *testing.T) {
		state := newUnprotectedFakeGitHub()
		client := newTestClient(t, state.handler(t))

		// Calling DismissStaleReviews.Disable when protection is 404 MUST NOT create PR review enforcement!
		dismissMgr := NewDismissStaleReviewsManager()
		if err := dismissMgr.Disable(context.Background(), client, Config{Owner: "o", Name: "r"}, &RepoInfo{DefaultBranch: "main", IsOrg: false}); err != nil {
			t.Fatalf("DismissStaleReviews.Disable on 404 failed: %v", err)
		}
		if state.protection != nil {
			t.Fatal("DismissStaleReviews.Disable unexpectedly created branch protection")
		}

		// Transferred repo (IsOrg: false) with residual org-only restrictions -> stripped on conversion!
		protWithOrgFields := &github.Protection{
			Restrictions: &github.BranchRestrictions{
				Teams: []*github.Team{{Slug: new("old-org-team")}},
			},
			RequiredPullRequestReviews: &github.PullRequestReviewsEnforcement{
				RequiredApprovingReviewCount: 2,
				DismissalRestrictions: &github.DismissalRestrictions{
					Teams: []*github.Team{{Slug: new("old-org-team")}},
				},
				BypassPullRequestAllowances: &github.BypassPullRequestAllowances{
					Users: []*github.User{{Login: new("old-admin")}},
				},
			},
		}
		req := protectionToRequest(protWithOrgFields, false)
		if req.Restrictions != nil ||
			req.RequiredPullRequestReviews.DismissalRestrictionsRequest != nil ||
			req.RequiredPullRequestReviews.BypassPullRequestAllowancesRequest != nil {
			t.Fatalf("expected org-only restrictions stripped on personal repo, got %+v", req)
		}
	})

	t.Run("standalone_push_protection_and_dependabot_updates_enable_prerequisites", func(t *testing.T) {
		state := newUnprotectedFakeGitHub()
		client := newTestClient(t, state.handler(t))
		cfg := Config{Owner: "o", Name: "r"}
		info := &RepoInfo{DefaultBranch: "main"}

		if err := NewSecretScanningPushProtectionManager().Enable(context.Background(), client, cfg, info); err != nil {
			t.Fatalf("SecretScanningPushProtection.Enable: %v", err)
		}
		if state.secretScanning != "enabled" || state.pushProtection != "enabled" {
			t.Fatalf("expected both secret_scanning and push_protection enabled, got %q / %q", state.secretScanning, state.pushProtection)
		}

		if err := NewDependabotSecurityUpdatesManager().Enable(context.Background(), client, cfg, info); err != nil {
			t.Fatalf("DependabotSecurityUpdates.Enable: %v", err)
		}
		if !state.vulnAlerts || !state.autoSecurityFixes {
			t.Fatalf("expected both vulnAlerts and autoSecurityFixes enabled, got %v / %v", state.vulnAlerts, state.autoSecurityFixes)
		}
	})

	t.Run("code_scanning_202_stalled_fails_closed_and_422_no_languages_skips", func(t *testing.T) {
		// 1. 202 Accepted where state never transitions to "configured" -> StatusError (never false PASS!)
		stalledMux := http.NewServeMux()
		stalledMux.HandleFunc("/repos/o/r/code-scanning/default-setup", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPatch {
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"run_id":99}`))
				return
			}
			mustWriteJSON(t, w, &github.DefaultSetupConfiguration{State: new("not-configured")})
		})
		stalledClient := newTestClient(t, stalledMux)
		reg := NewSecuritySettingsRegistry(&nopLogger{}, &TokenCapabilities{IsFineGrained: true})
		reg.RegisterSetting("code_scanning_default_setup", NewCodeScanningDefaultSetupManager())

		applied := reg.ApplyAll(context.Background(), stalledClient, Config{
			Owner:                    "o",
			Name:                     "r",
			CodeScanningPollInterval: time.Microsecond,
		}, &RepoInfo{DefaultBranch: "main"})
		if applied[0].Status != StatusError {
			t.Fatalf("got %s (%s), want ERROR when 202 CodeQL stays not-configured", applied[0].Status, applied[0].Detail)
		}

		// 2. 422 "CodeQL cannot analyze" -> degrades to SKIP!
		langMux := http.NewServeMux()
		langMux.HandleFunc("/repos/o/r/code-scanning/default-setup", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPatch {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"message":"CodeQL cannot analyze this repository: no supported languages"}`))
				return
			}
			mustWriteJSON(t, w, &github.DefaultSetupConfiguration{State: new("not-configured")})
		})
		langClient := newTestClient(t, langMux)
		appliedLang := reg.ApplyAll(context.Background(), langClient, Config{Owner: "o", Name: "r"}, &RepoInfo{DefaultBranch: "main"})
		if appliedLang[0].Status != StatusSkipped {
			t.Fatalf("got %s (%s), want SKIP on 422 unsupported CodeQL language", appliedLang[0].Status, appliedLang[0].Detail)
		}
	})
}
