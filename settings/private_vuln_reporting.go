package settings

import (
	"context"
	"fmt"
	"net/http"

	"github.com/google/go-github/v93/github"
)

// PrivateVulnReportingManager checks whether GitHub Private Vulnerability Reporting
// is enabled on public repositories so researchers can report issues privately.
type PrivateVulnReportingManager struct {
	setting SecuritySetting
}

func NewPrivateVulnReportingManager() *PrivateVulnReportingManager {
	return &PrivateVulnReportingManager{
		setting: SecuritySetting{
			Name:              "private_vulnerability_reporting",
			Description:       "Private vulnerability reporting is enabled for researchers",
			RemediationAction: "enable private vulnerability reporting",
			Type:              SecurityTypeSecurityFeature,
			Visibility:        VisibilityPublicOnly,
			Plan:              PlanAny,
			Severity:          SeverityMedium,
			RequiredScopes:    []string{"repo"},
			IsAvailable: func(info *RepoInfo) (bool, string) {
				if info != nil && info.IsPrivate {
					return false, "requires public repository (private vulnerability reporting is public-only)"
				}
				return true, ""
			},
		},
	}
}

func (m *PrivateVulnReportingManager) GetSetting() SecuritySetting { return m.setting }

func (m *PrivateVulnReportingManager) GetValue(ctx context.Context, client *github.Client, config Config, info *RepoInfo) SecuritySettingValue {
	enabled, resp, err := client.Repositories.IsPrivateReportingEnabled(ctx, config.Owner, config.Name)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return SecuritySettingValue{Enabled: false}
		}
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking private vulnerability reporting: %w", err)}
	}
	return SecuritySettingValue{Enabled: enabled}
}

func (m *PrivateVulnReportingManager) Enable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	resp, err := client.Repositories.EnablePrivateReporting(ctx, config.Owner, config.Name)
	if err != nil && resp != nil && resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("private vulnerability reporting not available for this repository")
	}
	return err
}

func (m *PrivateVulnReportingManager) Disable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	_, err := client.Repositories.DisablePrivateReporting(ctx, config.Owner, config.Name)
	return err
}
