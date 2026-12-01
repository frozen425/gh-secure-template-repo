package settings

import (
	"context"
	"fmt"

	"github.com/google/go-github/v93/github"
)

// SecretScanningManager checks whether GitHub secret scanning is enabled.
type SecretScanningManager struct {
	setting SecuritySetting
}

func NewSecretScanningManager() *SecretScanningManager {
	return &SecretScanningManager{
		setting: SecuritySetting{
			Name:              "secret_scanning",
			Description:       "Secret scanning is enabled to detect leaked credentials",
			RemediationAction: "enable secret scanning in security_and_analysis",
			Type:              SecurityTypeSecurityFeature,
			Visibility:        VisibilityAny,
			Plan:              PlanAny,
			Severity:          SeverityCritical,
			RequiredScopes:    []string{"repo"},
			IsAvailable:       ghasFeatureAvailable,
		},
	}
}

func (m *SecretScanningManager) GetSetting() SecuritySetting { return m.setting }

func (m *SecretScanningManager) GetValue(ctx context.Context, client *github.Client, config Config, info *RepoInfo) SecuritySettingValue {
	snap := info.EnsureSnapshot()
	repo, err := snap.GetRepo(ctx, client, config.Owner, config.Name)
	if err != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking secret scanning: %w", err)}
	}

	sa := repo.GetSecurityAndAnalysis()
	if sa == nil || sa.GetSecretScanning() == nil {
		return SecuritySettingValue{Enabled: false}
	}

	return SecuritySettingValue{
		Enabled: sa.GetSecretScanning().GetStatus() == "enabled",
	}
}

func (m *SecretScanningManager) Enable(ctx context.Context, client *github.Client, config Config, _ *RepoInfo) error {
	_, _, err := client.Repositories.Edit(ctx, config.Owner, config.Name, &github.Repository{
		SecurityAndAnalysis: &github.SecurityAndAnalysis{
			SecretScanning: &github.SecretScanning{
				Status: new("enabled"),
			},
		},
	})
	return err
}

func (m *SecretScanningManager) Disable(ctx context.Context, client *github.Client, config Config, _ *RepoInfo) error {
	_, _, err := client.Repositories.Edit(ctx, config.Owner, config.Name, &github.Repository{
		SecurityAndAnalysis: &github.SecurityAndAnalysis{
			SecretScanning: &github.SecretScanning{
				Status: new("disabled"),
			},
		},
	})
	return err
}

// SecretScanningPushProtectionManager checks whether push protection blocks
// commits containing secrets.
type SecretScanningPushProtectionManager struct {
	setting SecuritySetting
}

func NewSecretScanningPushProtectionManager() *SecretScanningPushProtectionManager {
	return &SecretScanningPushProtectionManager{
		setting: SecuritySetting{
			Name:              "secret_scanning_push_protection",
			Description:       "Push protection blocks commits containing secrets",
			RemediationAction: "enable secret scanning push protection in security_and_analysis",
			Type:              SecurityTypeSecurityFeature,
			Visibility:        VisibilityAny,
			Plan:              PlanAny,
			Severity:          SeverityCritical,
			RequiredScopes:    []string{"repo"},
			IsAvailable:       ghasFeatureAvailable,
		},
	}
}

func (m *SecretScanningPushProtectionManager) GetSetting() SecuritySetting { return m.setting }

func (m *SecretScanningPushProtectionManager) GetValue(ctx context.Context, client *github.Client, config Config, info *RepoInfo) SecuritySettingValue {
	snap := info.EnsureSnapshot()
	repo, err := snap.GetRepo(ctx, client, config.Owner, config.Name)
	if err != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking push protection: %w", err)}
	}

	sa := repo.GetSecurityAndAnalysis()
	if sa == nil || sa.GetSecretScanningPushProtection() == nil {
		return SecuritySettingValue{Enabled: false}
	}

	return SecuritySettingValue{
		Enabled: sa.GetSecretScanningPushProtection().GetStatus() == "enabled",
	}
}

func (m *SecretScanningPushProtectionManager) Enable(ctx context.Context, client *github.Client, config Config, _ *RepoInfo) error {
	_, _, err := client.Repositories.Edit(ctx, config.Owner, config.Name, &github.Repository{
		SecurityAndAnalysis: &github.SecurityAndAnalysis{
			SecretScanning: &github.SecretScanning{
				Status: new("enabled"),
			},
			SecretScanningPushProtection: &github.SecretScanningPushProtection{
				Status: new("enabled"),
			},
		},
	})
	return err
}

func (m *SecretScanningPushProtectionManager) Disable(ctx context.Context, client *github.Client, config Config, _ *RepoInfo) error {
	_, _, err := client.Repositories.Edit(ctx, config.Owner, config.Name, &github.Repository{
		SecurityAndAnalysis: &github.SecurityAndAnalysis{
			SecretScanningPushProtection: &github.SecretScanningPushProtection{
				Status: new("disabled"),
			},
		},
	})
	return err
}
