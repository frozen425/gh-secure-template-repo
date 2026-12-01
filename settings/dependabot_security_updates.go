package settings

import (
	"context"
	"fmt"
	"net/http"

	"github.com/google/go-github/v93/github"
)

// DependabotSecurityUpdatesManager checks whether Dependabot automated security
// updates (automatic remediation PRs for vulnerable dependencies) are enabled.
type DependabotSecurityUpdatesManager struct {
	setting SecuritySetting
}

func NewDependabotSecurityUpdatesManager() *DependabotSecurityUpdatesManager {
	return &DependabotSecurityUpdatesManager{
		setting: SecuritySetting{
			Name:              "dependabot_security_updates",
			Description:       "Dependabot automated security updates are enabled",
			RemediationAction: "enable Dependabot automated security fixes",
			Type:              SecurityTypeSecurityFeature,
			Visibility:        VisibilityAny,
			Plan:              PlanAny,
			Severity:          SeverityHigh,
			RequiredScopes:    []string{"repo"},
			IsAvailable: func(_ *RepoInfo) (bool, string) {
				return true, ""
			},
		},
	}
}

func (m *DependabotSecurityUpdatesManager) GetSetting() SecuritySetting { return m.setting }

func (m *DependabotSecurityUpdatesManager) GetValue(ctx context.Context, client *github.Client, config Config, _ *RepoInfo) SecuritySettingValue {
	fixes, resp, err := client.Repositories.GetAutomatedSecurityFixes(ctx, config.Owner, config.Name)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return SecuritySettingValue{Enabled: false}
		}
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking Dependabot security updates: %w", err)}
	}
	if fixes.GetEnabled() && fixes.GetPaused() {
		return SecuritySettingValue{
			Enabled: false,
			Detail:  "enabled but paused",
		}
	}
	return SecuritySettingValue{Enabled: fixes.GetEnabled()}
}

func (m *DependabotSecurityUpdatesManager) Enable(ctx context.Context, client *github.Client, config Config, _ *RepoInfo) error {
	if _, err := client.Repositories.EnableVulnerabilityAlerts(ctx, config.Owner, config.Name); err != nil {
		return fmt.Errorf("enabling prerequisite Dependabot vulnerability alerts: %w", err)
	}
	_, err := client.Repositories.EnableAutomatedSecurityFixes(ctx, config.Owner, config.Name)
	return err
}

func (m *DependabotSecurityUpdatesManager) Disable(ctx context.Context, client *github.Client, config Config, _ *RepoInfo) error {
	_, err := client.Repositories.DisableAutomatedSecurityFixes(ctx, config.Owner, config.Name)
	return err
}
