package settings

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/go-github/v93/github"
)

// RequirePRReviewsManager checks whether PRs targeting the default branch require
// at least config.MinReviewers approving reviews (and Code Owner reviews when
// config.RequireCodeOwners is true).
type RequirePRReviewsManager struct {
	setting SecuritySetting
}

func NewRequirePRReviewsManager() *RequirePRReviewsManager {
	return &RequirePRReviewsManager{
		setting: SecuritySetting{
			Name:              "require_pr_reviews",
			Description:       "Pull requests require approving reviews before merge",
			RemediationAction: "require approving pull request reviews on default branch",
			Type:              SecurityTypeBranchProtection,
			Visibility:        VisibilityAny,
			Plan:              PlanAny,
			Severity:          SeverityCritical,
			RequiredScopes:    []string{"repo"},
			IsAvailable:       branchProtectionAvailable,
		},
	}
}

func (m *RequirePRReviewsManager) GetSetting() SecuritySetting { return m.setting }

func (m *RequirePRReviewsManager) GetValue(ctx context.Context, client *github.Client, config Config, info *RepoInfo) SecuritySettingValue {
	minRequired := max(config.MinReviewers, 1)
	branch := info.DefaultBranchName()

	snap := info.EnsureSnapshot()
	protection, notFound, err := snap.GetProtection(ctx, client, config.Owner, config.Name, branch)
	if err != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking PR review requirements: %w", err)}
	}

	var (
		hasAnyPRPolicy      bool
		effectiveMaxCount   int
		effectiveCodeOwners bool
	)

	if !notFound {
		if reviews := protection.GetRequiredPullRequestReviews(); reviews != nil {
			hasAnyPRPolicy = true
			effectiveMaxCount = reviews.RequiredApprovingReviewCount
			effectiveCodeOwners = reviews.RequireCodeOwnerReviews
			codeOwnersOK := !config.RequireCodeOwners || effectiveCodeOwners
			if effectiveMaxCount >= minRequired && codeOwnersOK {
				return SecuritySettingValue{
					Enabled: true,
					Value: map[string]any{
						"required_approving_review_count": effectiveMaxCount,
						"minimum_required":                minRequired,
						"require_code_owner_reviews":      effectiveCodeOwners,
						"source":                          "branch_protection",
					},
				}
			}
		}
	}

	rules, rErr := snap.GetBranchRules(ctx, client, config.Owner, config.Name, branch)
	if rErr != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking branch rules: %w", rErr)}
	}
	if rules != nil {
		for _, prRule := range rules.GetPullRequest() {
			if prRule == nil {
				continue
			}
			hasAnyPRPolicy = true
			params := prRule.Parameters
			if params.RequiredApprovingReviewCount > effectiveMaxCount {
				effectiveMaxCount = params.RequiredApprovingReviewCount
			}
			if params.RequireCodeOwnerReview {
				effectiveCodeOwners = true
			}
		}
		if len(rules.GetPullRequest()) > 0 {
			codeOwnersOK := !config.RequireCodeOwners || effectiveCodeOwners
			if effectiveMaxCount >= minRequired && codeOwnersOK {
				return SecuritySettingValue{
					Enabled: true,
					Detail:  "enabled (via ruleset)",
					Value: map[string]any{
						"required_approving_review_count": effectiveMaxCount,
						"minimum_required":                minRequired,
						"require_code_owner_reviews":      effectiveCodeOwners,
						"source":                          "ruleset",
					},
				}
			}
		}
	}

	var failDetail string
	if hasAnyPRPolicy {
		if effectiveMaxCount < minRequired {
			failDetail = fmt.Sprintf("approving reviews %d < required %d", effectiveMaxCount, minRequired)
		} else if config.RequireCodeOwners && !effectiveCodeOwners {
			failDetail = "code owner reviews not enabled"
		}
	}

	return SecuritySettingValue{
		Enabled: false,
		Detail:  failDetail,
	}
}

func (m *RequirePRReviewsManager) Enable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	minRequired := max(config.MinReviewers, 1)
	return updatePRReviewEnforcement(ctx, client, config.Owner, config.Name, info, minRequired, true, func(req *github.PullRequestReviewsEnforcementUpdate) {
		if req.RequiredApprovingReviewCount < minRequired {
			req.RequiredApprovingReviewCount = minRequired
		}
		if config.RequireCodeOwners {
			req.RequireCodeOwnerReviews = new(true)
		}
	})
}

func (m *RequirePRReviewsManager) Disable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	branch := info.DefaultBranchName()
	if branch == "" {
		return errors.New("repository has no default branch (empty or uninitialized repository)")
	}
	resp, err := client.Repositories.RemovePullRequestReviewEnforcement(ctx, config.Owner, config.Name, branch)
	if err != nil && resp != nil && resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return err
}
