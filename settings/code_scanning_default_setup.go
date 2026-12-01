package settings

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/go-github/v93/github"
)

const (
	defaultCodeScanningPollAttempts = 6
	defaultCodeScanningPollInterval = 2 * time.Second
)

// CodeScanningDefaultSetupManager checks whether GitHub CodeQL code scanning
// default setup is configured on the repository.
type CodeScanningDefaultSetupManager struct {
	setting SecuritySetting
}

func NewCodeScanningDefaultSetupManager() *CodeScanningDefaultSetupManager {
	return &CodeScanningDefaultSetupManager{
		setting: SecuritySetting{
			Name:              "code_scanning_default_setup",
			Description:       "CodeQL code scanning default setup is configured",
			RemediationAction: "enable CodeQL code scanning default setup",
			Type:              SecurityTypeSecurityFeature,
			Visibility:        VisibilityAny,
			Plan:              PlanAny,
			Severity:          SeverityMedium,
			RequiredScopes:    []string{"repo"},
			IsAvailable:       ghasFeatureAvailable,
		},
	}
}

func (m *CodeScanningDefaultSetupManager) GetSetting() SecuritySetting { return m.setting }

func (m *CodeScanningDefaultSetupManager) GetValue(ctx context.Context, client *github.Client, config Config, _ *RepoInfo) SecuritySettingValue {
	cfg, resp, err := client.CodeScanning.GetDefaultSetupConfiguration(ctx, config.Owner, config.Name)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return SecuritySettingValue{Enabled: false, Detail: "not configured"}
		}
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking CodeQL default setup: %w", err)}
	}

	state := strings.ToLower(cfg.GetState())
	if state == "configured" {
		return SecuritySettingValue{
			Enabled: true,
			Value: map[string]any{
				"state":       state,
				"query_suite": cfg.GetQuerySuite(),
				"languages":   cfg.GetLanguages(),
			},
		}
	}
	return SecuritySettingValue{
		Enabled: false,
		Detail:  fmt.Sprintf("state is %q", state),
	}
}

func (m *CodeScanningDefaultSetupManager) Enable(ctx context.Context, client *github.Client, config Config, _ *RepoInfo) error {
	_, _, err := client.CodeScanning.UpdateDefaultSetupConfiguration(ctx, config.Owner, config.Name, &github.UpdateDefaultSetupConfigurationOptions{
		State: "configured",
	})
	if _, ok := errors.AsType[*github.AcceptedError](err); ok {
		return waitForCodeScanningState(ctx, client, config, "configured")
	}
	return err
}

func (m *CodeScanningDefaultSetupManager) Disable(ctx context.Context, client *github.Client, config Config, _ *RepoInfo) error {
	_, _, err := client.CodeScanning.UpdateDefaultSetupConfiguration(ctx, config.Owner, config.Name, &github.UpdateDefaultSetupConfigurationOptions{
		State: "not-configured",
	})
	if _, ok := errors.AsType[*github.AcceptedError](err); ok {
		return waitForCodeScanningState(ctx, client, config, "not-configured")
	}
	return err
}

func waitForCodeScanningState(ctx context.Context, client *github.Client, config Config, wantState string) error {
	interval := config.CodeScanningPollInterval
	if interval <= 0 {
		interval = defaultCodeScanningPollInterval
	}

	lastState := "unknown"
	for attempt := range defaultCodeScanningPollAttempts {
		if attempt > 0 {
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		} else if err := ctx.Err(); err != nil {
			return err
		}

		cfg, resp, err := client.CodeScanning.GetDefaultSetupConfiguration(ctx, config.Owner, config.Name)
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusNotFound {
				lastState = "not-found"
				continue
			}
			return fmt.Errorf("polling CodeQL default setup state: %w", err)
		}
		lastState = strings.ToLower(cfg.GetState())
		if lastState == wantState {
			return nil
		}
	}

	return fmt.Errorf("code scanning default setup accepted (HTTP 202) but remained %q (want %q) after %d polls", lastState, wantState, defaultCodeScanningPollAttempts)
}
