package settings

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/go-github/v93/github"
)

// BranchProtectionManager checks whether the default branch is protected via
// classic branch protection or an active GitHub Repository/Organization Ruleset.
type BranchProtectionManager struct {
	setting SecuritySetting
}

func NewBranchProtectionManager() *BranchProtectionManager {
	return &BranchProtectionManager{
		setting: SecuritySetting{
			Name:              "branch_protection",
			Description:       "Default branch has protection rules enabled",
			RemediationAction: "enable branch protection on default branch",
			Type:              SecurityTypeBranchProtection,
			Visibility:        VisibilityAny,
			Plan:              PlanAny,
			Severity:          SeverityCritical,
			RequiredScopes:    []string{"repo"},
			IsAvailable:       branchProtectionAvailable,
		},
	}
}

func (m *BranchProtectionManager) GetSetting() SecuritySetting { return m.setting }

func (m *BranchProtectionManager) GetValue(ctx context.Context, client *github.Client, config Config, info *RepoInfo) SecuritySettingValue {
	branch := info.DefaultBranchName()
	snap := info.EnsureSnapshot()
	_, notFound, err := snap.GetProtection(ctx, client, config.Owner, config.Name, branch)
	if err != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking branch protection: %w", err)}
	}
	if !notFound {
		return SecuritySettingValue{
			Enabled: true,
			Value:   map[string]any{"branch": branch, "source": "branch_protection"},
		}
	}

	rules, rErr := snap.GetBranchRules(ctx, client, config.Owner, config.Name, branch)
	if rErr != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking branch rules: %w", rErr)}
	}
	if hasAnyEffectiveBranchRule(rules) {
		return SecuritySettingValue{
			Enabled: true,
			Detail:  "enabled (via ruleset)",
			Value:   map[string]any{"branch": branch, "source": "ruleset"},
		}
	}

	return SecuritySettingValue{Enabled: false}
}

func (m *BranchProtectionManager) Enable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	minReviewers := max(config.MinReviewers, 1)
	return upsertBranchProtection(ctx, client, config.Owner, config.Name, info, func(req *github.ProtectionRequest) {
		if req.RequiredPullRequestReviews == nil {
			req.RequiredPullRequestReviews = &github.PullRequestReviewsEnforcementRequest{}
		}
		if req.RequiredPullRequestReviews.RequiredApprovingReviewCount < minReviewers {
			req.RequiredPullRequestReviews.RequiredApprovingReviewCount = minReviewers
		}
		req.RequiredPullRequestReviews.DismissStaleReviews = true
		if config.RequireCodeOwners {
			req.RequiredPullRequestReviews.RequireCodeOwnerReviews = true
		}

		req.EnforceAdmins = true
		req.AllowForcePushes = new(false)
		req.AllowDeletions = new(false)
		req.RequiredConversationResolution = new(true)

		if len(config.RequiredChecks) > 0 {
			var existing []*github.RequiredStatusCheck
			if req.RequiredStatusChecks != nil && req.RequiredStatusChecks.Checks != nil {
				existing = *req.RequiredStatusChecks.Checks
			}
			seen := make(map[string]bool, len(existing)+len(config.RequiredChecks))
			merged := make([]*github.RequiredStatusCheck, 0, len(existing)+len(config.RequiredChecks))
			for _, c := range existing {
				if c != nil && c.Context != "" && !seen[c.Context] {
					seen[c.Context] = true
					merged = append(merged, c)
				}
			}
			for _, c := range config.RequiredChecks {
				if c != "" && !seen[c] {
					seen[c] = true
					merged = append(merged, &github.RequiredStatusCheck{Context: c})
				}
			}
			req.RequiredStatusChecks = &github.RequiredStatusChecks{
				Strict: true,
				Checks: &merged,
			}
		}
	})
}

func (m *BranchProtectionManager) Disable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	branch := info.DefaultBranchName()
	if branch == "" {
		return errors.New("repository has no default branch (empty or uninitialized repository)")
	}
	resp, err := client.Repositories.RemoveBranchProtection(ctx, config.Owner, config.Name, branch)
	if err != nil && resp != nil && resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return err
}
