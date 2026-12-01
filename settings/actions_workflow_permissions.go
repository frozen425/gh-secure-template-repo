package settings

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/go-github/v93/github"
)

// ActionsWorkflowPermissionsManager checks whether GitHub Actions workflows
// default to least-privilege read-only GITHUB_TOKEN permissions and cannot
// approve pull request reviews.
type ActionsWorkflowPermissionsManager struct {
	setting SecuritySetting
}

func NewActionsWorkflowPermissionsManager() *ActionsWorkflowPermissionsManager {
	return &ActionsWorkflowPermissionsManager{
		setting: SecuritySetting{
			Name:              "actions_workflow_permissions",
			Description:       "GitHub Actions GITHUB_TOKEN defaults to read-only and cannot approve PRs",
			RemediationAction: "set default workflow permissions to read and disable PR approval",
			Type:              SecurityTypeRepoSetting,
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

func (m *ActionsWorkflowPermissionsManager) GetSetting() SecuritySetting { return m.setting }

func (m *ActionsWorkflowPermissionsManager) GetValue(ctx context.Context, client *github.Client, config Config, _ *RepoInfo) SecuritySettingValue {
	perms, resp, err := client.Repositories.GetDefaultWorkflowPermissions(ctx, config.Owner, config.Name)
	if err != nil {
		if resp != nil && (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusConflict) {
			return SecuritySettingValue{
				Skipped: true,
				Detail:  "GitHub Actions is disabled or managed by organization policy",
			}
		}
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking workflow permissions: %w", err)}
	}

	defaultPerm := strings.ToLower(perms.GetDefaultWorkflowPermissions())
	canApprove := perms.GetCanApprovePullRequestReviews()
	if defaultPerm == "read" && !canApprove {
		return SecuritySettingValue{
			Enabled: true,
			Value: map[string]any{
				"default_workflow_permissions":     defaultPerm,
				"can_approve_pull_request_reviews": canApprove,
			},
		}
	}

	var reasons []string
	if defaultPerm != "read" {
		reasons = append(reasons, fmt.Sprintf("default permission is %q (want \"read\")", defaultPerm))
	}
	if canApprove {
		reasons = append(reasons, "workflows can approve PR reviews")
	}

	return SecuritySettingValue{
		Enabled: false,
		Detail:  strings.Join(reasons, "; "),
	}
}

func (m *ActionsWorkflowPermissionsManager) Enable(ctx context.Context, client *github.Client, config Config, _ *RepoInfo) error {
	_, resp, err := client.Repositories.UpdateDefaultWorkflowPermissions(ctx, config.Owner, config.Name, github.DefaultWorkflowPermissionRepository{
		DefaultWorkflowPermissions:   new("read"),
		CanApprovePullRequestReviews: new(false),
	})
	if err != nil && resp != nil && (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusConflict) {
		return fmt.Errorf("cannot update workflow permissions (GitHub Actions is disabled or locked by organization policy): %w", err)
	}
	return err
}

func (m *ActionsWorkflowPermissionsManager) Disable(ctx context.Context, client *github.Client, config Config, _ *RepoInfo) error {
	_, _, err := client.Repositories.UpdateDefaultWorkflowPermissions(ctx, config.Owner, config.Name, github.DefaultWorkflowPermissionRepository{
		DefaultWorkflowPermissions:   new("write"),
		CanApprovePullRequestReviews: new(false),
	})
	return err
}
