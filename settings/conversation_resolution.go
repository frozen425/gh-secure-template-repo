package settings

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/go-github/v93/github"
)

// ConversationResolutionManager checks whether all pull request review threads
// must be resolved before merging to the default branch.
type ConversationResolutionManager struct {
	setting SecuritySetting
}

func NewConversationResolutionManager() *ConversationResolutionManager {
	return &ConversationResolutionManager{
		setting: SecuritySetting{
			Name:              "conversation_resolution",
			Description:       "Pull request review conversations must be resolved before merge",
			RemediationAction: "require conversation resolution before merging on default branch",
			Type:              SecurityTypeBranchProtection,
			Visibility:        VisibilityAny,
			Plan:              PlanAny,
			Severity:          SeverityMedium,
			RequiredScopes:    []string{"repo"},
			IsAvailable:       branchProtectionAvailable,
		},
	}
}

func (m *ConversationResolutionManager) GetSetting() SecuritySetting { return m.setting }

func (m *ConversationResolutionManager) GetValue(ctx context.Context, client *github.Client, config Config, info *RepoInfo) SecuritySettingValue {
	branch := info.DefaultBranchName()
	snap := info.EnsureSnapshot()
	protection, notFound, err := snap.GetProtection(ctx, client, config.Owner, config.Name, branch)
	if err != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking conversation resolution: %w", err)}
	}
	if !notFound && protection.GetRequiredConversationResolution().GetEnabled() {
		return SecuritySettingValue{Enabled: true}
	}

	rules, rErr := snap.GetBranchRules(ctx, client, config.Owner, config.Name, branch)
	if rErr != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking branch rules: %w", rErr)}
	}
	if rules != nil {
		for _, prRule := range rules.GetPullRequest() {
			if prRule != nil && prRule.Parameters.RequiredReviewThreadResolution {
				return SecuritySettingValue{
					Enabled: true,
					Detail:  "enabled (via ruleset)",
				}
			}
		}
	}

	return SecuritySettingValue{Enabled: false}
}

func (m *ConversationResolutionManager) Enable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	return upsertBranchProtection(ctx, client, config.Owner, config.Name, info, func(req *github.ProtectionRequest) {
		req.RequiredConversationResolution = new(true)
	})
}

func (m *ConversationResolutionManager) Disable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	branch := info.DefaultBranchName()
	if branch == "" {
		return errors.New("repository has no default branch (empty or uninitialized repository)")
	}
	protection, resp, err := client.Repositories.GetBranchProtection(ctx, config.Owner, config.Name, branch)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return nil
		}
		return fmt.Errorf("cannot read existing protection to disable conversation resolution: %w", err)
	}

	req := protectionToRequest(protection, info.IsOrgRepo())
	req.RequiredConversationResolution = new(false)

	_, _, err = client.Repositories.UpdateBranchProtection(ctx, config.Owner, config.Name, branch, req)
	return err
}
