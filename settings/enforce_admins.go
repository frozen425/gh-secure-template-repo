package settings

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/go-github/v93/github"
)

// EnforceAdminsManager checks whether branch protection and all governing
// rulesets on the default branch apply equally to repository administrators
// without active bypass actors.
type EnforceAdminsManager struct {
	setting SecuritySetting
}

func NewEnforceAdminsManager() *EnforceAdminsManager {
	return &EnforceAdminsManager{
		setting: SecuritySetting{
			Name:              "enforce_admins",
			Description:       "Branch protection rules apply to repository administrators",
			RemediationAction: "enable administrator enforcement on default branch",
			Type:              SecurityTypeBranchProtection,
			Visibility:        VisibilityAny,
			Plan:              PlanAny,
			Severity:          SeverityHigh,
			RequiredScopes:    []string{"repo"},
			IsAvailable:       branchProtectionAvailable,
		},
	}
}

func (m *EnforceAdminsManager) GetSetting() SecuritySetting { return m.setting }

func (m *EnforceAdminsManager) GetValue(ctx context.Context, client *github.Client, config Config, info *RepoInfo) SecuritySettingValue {
	branch := info.DefaultBranchName()
	snap := info.EnsureSnapshot()
	protection, notFound, err := snap.GetProtection(ctx, client, config.Owner, config.Name, branch)
	if err != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking enforce admins: %w", err)}
	}

	rules, rErr := snap.GetBranchRules(ctx, client, config.Owner, config.Name, branch)
	if rErr != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking branch rules: %w", rErr)}
	}

	hasRules := hasAnyEffectiveBranchRule(rules)
	if notFound && !hasRules {
		return SecuritySettingValue{Enabled: false}
	}

	if !notFound {
		if admin := protection.GetEnforceAdmins(); admin == nil || !admin.Enabled {
			return SecuritySettingValue{
				Enabled: false,
				Detail:  "classic branch protection does not enforce rules on administrators",
			}
		}
	}

	if hasRules {
		govRulesets, uninspectable, rsErr := snap.GetGoverningRulesets(ctx, client, config.Owner, config.Name, branch)
		if rsErr != nil {
			return SecuritySettingValue{
				Enabled: false,
				Error:   fmt.Errorf("error checking governing rulesets: %w", rsErr),
			}
		}
		if uninspectable || len(govRulesets) == 0 {
			return SecuritySettingValue{
				Skipped: true,
				Detail:  "cannot verify ruleset bypass_actors: insufficient ruleset write visibility",
			}
		}
		for _, rs := range govRulesets {
			if rs != nil && rs.BypassActors != nil {
				if hasActiveBypassActor(rs.BypassActors) {
					return SecuritySettingValue{
						Enabled: false,
						Detail:  fmt.Sprintf("ruleset %q allows bypass actors", rs.GetName()),
					}
				}
			}
		}
		for _, rs := range govRulesets {
			if rs == nil || rs.BypassActors == nil {
				return SecuritySettingValue{
					Skipped: true,
					Detail:  "cannot verify ruleset bypass_actors: insufficient ruleset write visibility",
				}
			}
		}

		if !notFound {
			return SecuritySettingValue{
				Enabled: true,
				Detail:  "enabled (classic + ruleset with zero bypass actors)",
			}
		}
		return SecuritySettingValue{
			Enabled: true,
			Detail:  "enabled (via ruleset with zero bypass actors)",
		}
	}

	return SecuritySettingValue{Enabled: true}
}

func hasActiveBypassActor(actors []*github.BypassActor) bool {
	for _, actor := range actors {
		if actor == nil {
			continue
		}
		mode := actor.GetBypassMode()
		if mode == nil || *mode != github.BypassModeNever {
			return true
		}
	}
	return false
}

func (m *EnforceAdminsManager) Enable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	branch := info.DefaultBranchName()
	if branch == "" {
		return errors.New("repository has no default branch (empty or uninitialized repository)")
	}

	freshSnap := NewRepoSnapshot(nil)
	govRulesets, _, rsErr := freshSnap.GetGoverningRulesets(ctx, client, config.Owner, config.Name, branch)
	if rsErr != nil {
		return fmt.Errorf("checking governing rulesets: %w", rsErr)
	}
	for _, rs := range govRulesets {
		if rs != nil && rs.BypassActors != nil && hasActiveBypassActor(rs.BypassActors) {
			return fmt.Errorf("governing ruleset %q has active bypass actors; remove bypass actors in repository/organization ruleset settings", rs.GetName())
		}
	}

	_, resp, err := client.Repositories.AddAdminEnforcement(ctx, config.Owner, config.Name, branch)
	if err != nil && resp != nil && resp.StatusCode == http.StatusNotFound {
		return upsertBranchProtection(ctx, client, config.Owner, config.Name, info, func(req *github.ProtectionRequest) {
			req.EnforceAdmins = true
		})
	}
	return err
}

func (m *EnforceAdminsManager) Disable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	branch := info.DefaultBranchName()
	if branch == "" {
		return errors.New("repository has no default branch (empty or uninitialized repository)")
	}
	resp, err := client.Repositories.RemoveAdminEnforcement(ctx, config.Owner, config.Name, branch)
	if err != nil && resp != nil && resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return err
}
