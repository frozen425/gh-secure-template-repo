package settings

import (
	"context"
	"fmt"
	"net/http"

	"github.com/google/go-github/v93/github"
)

// SignedCommitsManager checks whether commits on the default branch must be
// cryptographically signed (via classic branch protection or an active ruleset).
type SignedCommitsManager struct {
	setting SecuritySetting
}

func NewSignedCommitsManager() *SignedCommitsManager {
	return &SignedCommitsManager{
		setting: SecuritySetting{
			Name:              "signed_commits",
			Description:       "Requires all commits to be cryptographically signed",
			RemediationAction: "require signed commits on default branch",
			Type:              SecurityTypeBranchProtection,
			Visibility:        VisibilityAny,
			Plan:              PlanAny,
			Severity:          SeverityMedium,
			RequiredScopes:    []string{"repo"},
			IsAvailable:       branchProtectionAvailable,
		},
	}
}

func (m *SignedCommitsManager) GetSetting() SecuritySetting { return m.setting }

func (m *SignedCommitsManager) GetValue(ctx context.Context, client *github.Client, config Config, info *RepoInfo) SecuritySettingValue {
	branch := info.DefaultBranchName()
	snap := info.EnsureSnapshot()
	protection, notFound, err := snap.GetProtection(ctx, client, config.Owner, config.Name, branch)
	if err != nil {
		return SecuritySettingValue{
			Enabled: false,
			Error:   fmt.Errorf("error checking signed commits: %w", err),
		}
	}
	if !notFound && protection.GetRequiredSignatures().GetEnabled() {
		return SecuritySettingValue{
			Enabled: true,
			Value:   map[string]any{"branch": branch, "source": "branch_protection"},
		}
	}

	rules, rErr := snap.GetBranchRules(ctx, client, config.Owner, config.Name, branch)
	if rErr != nil {
		return SecuritySettingValue{
			Enabled: false,
			Error:   fmt.Errorf("error checking branch rules: %w", rErr),
		}
	}
	if rules != nil && len(rules.GetRequiredSignatures()) > 0 {
		return SecuritySettingValue{
			Enabled: true,
			Detail:  "enabled (via ruleset)",
			Value:   map[string]any{"branch": branch, "source": "ruleset"},
		}
	}

	return SecuritySettingValue{Enabled: false}
}

func (m *SignedCommitsManager) Enable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	if avail, reason := m.setting.IsAvailable(info); !avail {
		return fmt.Errorf("signed commits not available: %s", reason)
	}
	branch := info.DefaultBranchName()
	_, resp, err := client.Repositories.RequireSignaturesOnProtectedBranch(ctx, config.Owner, config.Name, branch)
	if err != nil && resp != nil && resp.StatusCode == http.StatusNotFound {
		if bErr := upsertBranchProtection(ctx, client, config.Owner, config.Name, info, func(*github.ProtectionRequest) {}); bErr != nil {
			return bErr
		}
		_, _, err = client.Repositories.RequireSignaturesOnProtectedBranch(ctx, config.Owner, config.Name, branch)
	}
	return err
}

func (m *SignedCommitsManager) Disable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	if avail, reason := m.setting.IsAvailable(info); !avail {
		return fmt.Errorf("signed commits not available: %s", reason)
	}
	resp, err := client.Repositories.OptionalSignaturesOnProtectedBranch(ctx, config.Owner, config.Name, info.DefaultBranchName())
	if err != nil && resp != nil && resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return err
}
