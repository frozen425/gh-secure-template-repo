package settings

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/go-github/v93/github"
)

// ForcePushProtectionManager checks whether non-fast-forward force pushes are
// blocked on the default branch (via branch protection or active ruleset).
type ForcePushProtectionManager struct {
	setting SecuritySetting
}

func NewForcePushProtectionManager() *ForcePushProtectionManager {
	return &ForcePushProtectionManager{
		setting: SecuritySetting{
			Name:              "force_push_protection",
			Description:       "Force pushes are blocked on the default branch",
			RemediationAction: "disable force pushes on default branch",
			Type:              SecurityTypeBranchProtection,
			Visibility:        VisibilityAny,
			Plan:              PlanAny,
			Severity:          SeverityHigh,
			RequiredScopes:    []string{"repo"},
			IsAvailable:       branchProtectionAvailable,
		},
	}
}

func (m *ForcePushProtectionManager) GetSetting() SecuritySetting { return m.setting }

func (m *ForcePushProtectionManager) GetValue(ctx context.Context, client *github.Client, config Config, info *RepoInfo) SecuritySettingValue {
	branch := info.DefaultBranchName()
	snap := info.EnsureSnapshot()
	protection, notFound, err := snap.GetProtection(ctx, client, config.Owner, config.Name, branch)
	if err != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking force push protection: %w", err)}
	}
	if !notFound {
		afp := protection.GetAllowForcePushes()
		if afp == nil || !afp.GetEnabled() {
			return SecuritySettingValue{Enabled: true}
		}
	}

	rules, rErr := snap.GetBranchRules(ctx, client, config.Owner, config.Name, branch)
	if rErr != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking branch rules: %w", rErr)}
	}
	if rules != nil && len(rules.GetNonFastForward()) > 0 {
		return SecuritySettingValue{
			Enabled: true,
			Detail:  "enabled (via ruleset)",
		}
	}

	return SecuritySettingValue{Enabled: false}
}

func (m *ForcePushProtectionManager) Enable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	return upsertBranchProtection(ctx, client, config.Owner, config.Name, info, func(req *github.ProtectionRequest) {
		req.AllowForcePushes = new(false)
	})
}

func (m *ForcePushProtectionManager) Disable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	branch := info.DefaultBranchName()
	if branch == "" {
		return errors.New("repository has no default branch (empty or uninitialized repository)")
	}
	protection, resp, err := client.Repositories.GetBranchProtection(ctx, config.Owner, config.Name, branch)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return nil
		}
		return fmt.Errorf("cannot read existing protection to update force push setting: %w", err)
	}

	req := protectionToRequest(protection, info.IsOrgRepo())
	req.AllowForcePushes = new(true)

	_, _, err = client.Repositories.UpdateBranchProtection(ctx, config.Owner, config.Name, branch, req)
	return err
}
