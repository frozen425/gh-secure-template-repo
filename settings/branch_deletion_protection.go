package settings

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/go-github/v93/github"
)

// BranchDeletionProtectionManager checks whether the default branch is protected
// from deletion (via classic branch protection or active ruleset).
type BranchDeletionProtectionManager struct {
	setting SecuritySetting
}

func NewBranchDeletionProtectionManager() *BranchDeletionProtectionManager {
	return &BranchDeletionProtectionManager{
		setting: SecuritySetting{
			Name:              "branch_deletion_protection",
			Description:       "Default branch is protected from deletion",
			RemediationAction: "disable branch deletions on default branch",
			Type:              SecurityTypeBranchProtection,
			Visibility:        VisibilityAny,
			Plan:              PlanAny,
			Severity:          SeverityHigh,
			RequiredScopes:    []string{"repo"},
			IsAvailable:       branchProtectionAvailable,
		},
	}
}

func (m *BranchDeletionProtectionManager) GetSetting() SecuritySetting { return m.setting }

func (m *BranchDeletionProtectionManager) GetValue(ctx context.Context, client *github.Client, config Config, info *RepoInfo) SecuritySettingValue {
	branch := info.DefaultBranchName()
	snap := info.EnsureSnapshot()
	protection, notFound, err := snap.GetProtection(ctx, client, config.Owner, config.Name, branch)
	if err != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking branch deletion protection: %w", err)}
	}
	if !notFound {
		ad := protection.GetAllowDeletions()
		if ad == nil || !ad.GetEnabled() {
			return SecuritySettingValue{Enabled: true}
		}
	}

	rules, rErr := snap.GetBranchRules(ctx, client, config.Owner, config.Name, branch)
	if rErr != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking branch rules: %w", rErr)}
	}
	if rules != nil && len(rules.GetDeletion()) > 0 {
		return SecuritySettingValue{
			Enabled: true,
			Detail:  "enabled (via ruleset)",
		}
	}

	return SecuritySettingValue{Enabled: false}
}

func (m *BranchDeletionProtectionManager) Enable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	return upsertBranchProtection(ctx, client, config.Owner, config.Name, info, func(req *github.ProtectionRequest) {
		req.AllowDeletions = new(false)
	})
}

func (m *BranchDeletionProtectionManager) Disable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	branch := info.DefaultBranchName()
	if branch == "" {
		return errors.New("repository has no default branch (empty or uninitialized repository)")
	}
	protection, resp, err := client.Repositories.GetBranchProtection(ctx, config.Owner, config.Name, branch)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return nil
		}
		return fmt.Errorf("cannot read existing protection to update deletion setting: %w", err)
	}

	req := protectionToRequest(protection, info.IsOrgRepo())
	req.AllowDeletions = new(true)

	_, _, err = client.Repositories.UpdateBranchProtection(ctx, config.Owner, config.Name, branch, req)
	return err
}
