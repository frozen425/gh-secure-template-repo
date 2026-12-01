package settings

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"

	"github.com/google/go-github/v93/github"
)

// RequireStatusChecksManager checks whether the default branch requires strict
// status checks (and all user-specified --required-checks contexts) before merge.
type RequireStatusChecksManager struct {
	setting SecuritySetting
}

func NewRequireStatusChecksManager() *RequireStatusChecksManager {
	return &RequireStatusChecksManager{
		setting: SecuritySetting{
			Name:              "require_status_checks",
			Description:       "Status checks must pass before merging",
			RemediationAction: "enable strict required status checks on default branch",
			Type:              SecurityTypeBranchProtection,
			Visibility:        VisibilityAny,
			Plan:              PlanAny,
			Severity:          SeverityHigh,
			RequiredScopes:    []string{"repo"},
			IsAvailable:       branchProtectionAvailable,
		},
	}
}

func (m *RequireStatusChecksManager) GetSetting() SecuritySetting { return m.setting }

func (m *RequireStatusChecksManager) GetValue(ctx context.Context, client *github.Client, config Config, info *RepoInfo) SecuritySettingValue {
	branch := info.DefaultBranchName()
	snap := info.EnsureSnapshot()
	protection, notFound, err := snap.GetProtection(ctx, client, config.Owner, config.Name, branch)
	if err != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking status checks: %w", err)}
	}

	var (
		hasStatusCheckPolicy bool
		classicStrict        bool
		classicContexts      = make(map[string]bool)
	)
	if !notFound {
		if sc := protection.GetRequiredStatusChecks(); sc != nil {
			hasStatusCheckPolicy = true
			classicStrict = sc.Strict
			classicContexts = collectProtectionCheckContexts(sc)
			missing := findMissingCheckContexts(classicContexts, config.RequiredChecks)
			if classicStrict && len(missing) == 0 && len(classicContexts) > 0 {
				return SecuritySettingValue{
					Enabled: true,
					Value: map[string]any{
						"strict":   sc.Strict,
						"contexts": classicContexts,
						"source":   "branch_protection",
					},
				}
			}
		}
	}

	rules, rErr := snap.GetBranchRules(ctx, client, config.Owner, config.Name, branch)
	if rErr != nil {
		return SecuritySettingValue{Enabled: false, Error: fmt.Errorf("error checking branch rules: %w", rErr)}
	}

	unionContexts := maps.Clone(classicContexts)
	anyStrict := classicStrict

	if rules != nil && len(rules.GetRequiredStatusChecks()) > 0 {
		hasStatusCheckPolicy = true
		for _, scRule := range rules.GetRequiredStatusChecks() {
			if scRule == nil {
				continue
			}
			params := scRule.Parameters
			if params.StrictRequiredStatusChecksPolicy {
				anyStrict = true
			}
			for _, rc := range params.RequiredStatusChecks {
				if c := rc.GetContext(); c != "" {
					unionContexts[c] = true
				}
			}
		}
		missing := findMissingCheckContexts(unionContexts, config.RequiredChecks)
		if anyStrict && len(missing) == 0 && len(unionContexts) > 0 {
			return SecuritySettingValue{
				Enabled: true,
				Detail:  "enabled (via ruleset)",
				Value: map[string]any{
					"strict":   true,
					"contexts": unionContexts,
					"source":   "ruleset",
				},
			}
		}
	}

	var failDetail string
	if hasStatusCheckPolicy {
		missing := findMissingCheckContexts(unionContexts, config.RequiredChecks)
		switch {
		case !anyStrict:
			failDetail = "strict up-to-date branch requirement is disabled"
		case len(missing) > 0:
			failDetail = fmt.Sprintf("missing required checks: %s", strings.Join(missing, ", "))
		case len(unionContexts) == 0:
			failDetail = "strict enabled but 0 status check contexts configured"
		}
	}

	return SecuritySettingValue{
		Enabled: false,
		Detail:  failDetail,
	}
}

func collectProtectionCheckContexts(sc *github.RequiredStatusChecks) map[string]bool {
	existing := make(map[string]bool)
	if sc == nil {
		return existing
	}
	if sc.Checks != nil {
		for _, c := range *sc.Checks {
			if c != nil && c.Context != "" {
				existing[c.Context] = true
			}
		}
	}
	if sc.Contexts != nil {
		for _, c := range *sc.Contexts {
			if c != "" {
				existing[c] = true
			}
		}
	}
	return existing
}

func findMissingCheckContexts(existing map[string]bool, required []string) []string {
	missing := make([]string, 0)
	for _, req := range required {
		if !existing[req] {
			missing = append(missing, req)
		}
	}
	return missing
}

func (m *RequireStatusChecksManager) Enable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	branch := info.DefaultBranchName()
	if branch == "" {
		return errors.New("repository has no default branch (empty or uninitialized repository)")
	}

	protection, pResp, pErr := client.Repositories.GetBranchProtection(ctx, config.Owner, config.Name, branch)
	if pErr != nil && (pResp == nil || pResp.StatusCode != http.StatusNotFound) {
		return fmt.Errorf("reading existing branch protection: %w", pErr)
	}

	var mergedChecks []*github.RequiredStatusCheck
	if protection != nil {
		mergedChecks = extractRequiredStatusChecks(protection.GetRequiredStatusChecks())
	}
	seen := make(map[string]bool, len(mergedChecks)+len(config.RequiredChecks))
	for _, c := range mergedChecks {
		seen[c.Context] = true
	}
	for _, reqCtx := range config.RequiredChecks {
		if reqCtx != "" && !seen[reqCtx] {
			seen[reqCtx] = true
			mergedChecks = append(mergedChecks, &github.RequiredStatusCheck{Context: reqCtx})
		}
	}

	if len(mergedChecks) == 0 {
		return errors.New("no status check contexts configured or supplied; pass --required-checks <ctx1,ctx2> to enable require_status_checks")
	}

	if protection == nil {
		return upsertBranchProtection(ctx, client, config.Owner, config.Name, info, func(pReq *github.ProtectionRequest) {
			pReq.RequiredStatusChecks = &github.RequiredStatusChecks{
				Strict: true,
				Checks: &mergedChecks,
			}
		})
	}

	updateReq := &github.RequiredStatusChecksRequest{
		Strict: new(true),
		Checks: mergedChecks,
	}
	_, resp, err := client.Repositories.UpdateRequiredStatusChecks(ctx, config.Owner, config.Name, branch, updateReq)
	if err != nil && resp != nil && resp.StatusCode == http.StatusNotFound {
		return upsertBranchProtection(ctx, client, config.Owner, config.Name, info, func(pReq *github.ProtectionRequest) {
			pReq.RequiredStatusChecks = &github.RequiredStatusChecks{
				Strict: true,
				Checks: &mergedChecks,
			}
		})
	}
	return err
}

func (m *RequireStatusChecksManager) Disable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error {
	branch := info.DefaultBranchName()
	if branch == "" {
		return errors.New("repository has no default branch (empty or uninitialized repository)")
	}
	resp, err := client.Repositories.RemoveRequiredStatusChecks(ctx, config.Owner, config.Name, branch)
	if err != nil && resp != nil && resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return err
}
