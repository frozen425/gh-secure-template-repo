package settings

import (
	"context"
	"fmt"

	"github.com/google/go-github/v93/github"
)

// DeleteBranchOnMergeManager checks whether head branches are automatically
// deleted after pull requests are merged.
type DeleteBranchOnMergeManager struct {
	setting SecuritySetting
}

func NewDeleteBranchOnMergeManager() *DeleteBranchOnMergeManager {
	return &DeleteBranchOnMergeManager{
		setting: SecuritySetting{
			Name:              "delete_branch_on_merge",
			Description:       "Head branches are automatically deleted after PR merge",
			RemediationAction: "enable delete_branch_on_merge on repository",
			Type:              SecurityTypeRepoSetting,
			Visibility:        VisibilityAny,
			Plan:              PlanAny,
			Severity:          SeverityLow,
			RequiredScopes:    []string{"repo"},
			IsAvailable: func(_ *RepoInfo) (bool, string) {
				return true, ""
			},
		},
	}
}

func (m *DeleteBranchOnMergeManager) GetSetting() SecuritySetting { return m.setting }

func (m *DeleteBranchOnMergeManager) GetValue(ctx context.Context, client *github.Client, config Config, info *RepoInfo) SecuritySettingValue {
	snap := info.EnsureSnapshot()
	repo, err := snap.GetRepo(ctx, client, config.Owner, config.Name)
	if err != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking delete branch on merge: %w", err)}
	}
	return SecuritySettingValue{
		Enabled: repo.GetDeleteBranchOnMerge(),
	}
}

func (m *DeleteBranchOnMergeManager) Enable(ctx context.Context, client *github.Client, config Config, _ *RepoInfo) error {
	_, _, err := client.Repositories.Edit(ctx, config.Owner, config.Name, &github.Repository{
		DeleteBranchOnMerge: new(true),
	})
	return err
}

func (m *DeleteBranchOnMergeManager) Disable(ctx context.Context, client *github.Client, config Config, _ *RepoInfo) error {
	_, _, err := client.Repositories.Edit(ctx, config.Owner, config.Name, &github.Repository{
		DeleteBranchOnMerge: new(false),
	})
	return err
}
