package settings

import (
	"context"
	"fmt"

	"github.com/google/go-github/v93/github"
)

// DismissStaleReviewsManager checks whether stale pull request approvals are
// automatically dismissed when new commits are pushed.
type DismissStaleReviewsManager struct {
	setting SecuritySetting
}

func NewDismissStaleReviewsManager() *DismissStaleReviewsManager {
	return &DismissStaleReviewsManager{
		setting: SecuritySetting{
			Name:              "dismiss_stale_reviews",
			Description:       "Stale pull request reviews are dismissed on new commits",
			RemediationAction: "enable dismiss stale pull request approvals on push",
			Type:              SecurityTypeBranchProtection,
			Visibility:        VisibilityAny,
			Plan:              PlanAny,
			Severity:          SeverityHigh,
			RequiredScopes:    []string{"repo"},
			IsAvailable:       branchProtectionAvailable,
		},
	}
}

func (m *DismissStaleReviewsManager) GetSetting() SecuritySetting { return m.setting }

func (m *DismissStaleReviewsManager) GetValue(ctx context.Context, client *github.Client, config Config, info *RepoInfo) SecuritySettingValue {
	branch := info.DefaultBranchName()
	snap := info.EnsureSnapshot()
	protection, notFound, err := snap.GetProtection(ctx, client, config.Owner, config.Name, branch)
	if err != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking dismiss stale reviews: %w", err)}
	}
	if !notFound {
		if reviews := protection.GetRequiredPullRequestReviews(); reviews != nil && reviews.DismissStaleReviews {
			return SecuritySettingValue{Enabled: true}
		}
	}

	rules, rErr := snap.GetBranchRules(ctx, client, config.Owner, config.Name, branch)
	if rErr != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking branch rules: %w", rErr)}
	}
	if rules != nil {
		for _, prRule := range rules.GetPullRequest() {
			if prRule != nil && prRule.Parameters.DismissStaleReviewsOnPush {
				return SecuritySettingValue{
					Enabled: true,
					Detail:  "enabled (via ruleset)",
				}
			}
		}
	}

	return SecuritySettingValue{Enabled: false}
}

func (m *DismissStaleReviewsManager) Enable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	minDefault := max(config.MinReviewers, 1)
	return updatePRReviewEnforcement(ctx, client, config.Owner, config.Name, info, minDefault, true, func(req *github.PullRequestReviewsEnforcementUpdate) {
		req.DismissStaleReviews = new(true)
	})
}

func (m *DismissStaleReviewsManager) Disable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	minDefault := max(config.MinReviewers, 1)
	return updatePRReviewEnforcement(ctx, client, config.Owner, config.Name, info, minDefault, false, func(req *github.PullRequestReviewsEnforcementUpdate) {
		req.DismissStaleReviews = new(false)
	})
}
