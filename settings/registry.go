package settings

import (
	"context"
	"fmt"
	"sync"

	"github.com/google/go-github/v93/github"

	applog "github.com/frozen425/gh-secure-template-repo/internal/log"
)

// SecuritySettingsRegistry manages registered repository security checks.
type SecuritySettingsRegistry struct {
	settings map[string]SecuritySettingManager
	order    []string // deterministic registration & remediation dependency order
	logger   applog.Logger
	token    *TokenCapabilities
}

// NewSecuritySettingsRegistry creates a new registry instance.
func NewSecuritySettingsRegistry(logger applog.Logger, token *TokenCapabilities) *SecuritySettingsRegistry {
	registry := &SecuritySettingsRegistry{
		settings: make(map[string]SecuritySettingManager),
		logger:   logger,
		token:    token,
	}
	logger.Debug("Created new SecuritySettingsRegistry")
	return registry
}

// RegisterSetting adds a security setting manager to the registry.
func (r *SecuritySettingsRegistry) RegisterSetting(name string, manager SecuritySettingManager) {
	r.settings[name] = manager
	r.order = append(r.order, name)
	r.logger.Debug("Registered security setting: %s - %s", name, manager.GetSetting().Description)
}

// GetManager retrieves a security setting manager by name.
func (r *SecuritySettingsRegistry) GetManager(name string) (SecuritySettingManager, bool) {
	manager, exists := r.settings[name]
	return manager, exists
}

// GetValue retrieves the current value of a named security setting.
func (r *SecuritySettingsRegistry) GetValue(ctx context.Context, name string, client *github.Client, config Config, info *RepoInfo) SecuritySettingValue {
	if manager, exists := r.GetManager(name); exists {
		return manager.GetValue(ctx, client, config, info)
	}
	return SecuritySettingValue{
		Enabled: false,
		Error:   fmt.Errorf("security setting not found: %s", name),
	}
}

// AssessAll evaluates every registered setting concurrently against a shared
// RepoSnapshot and returns results in deterministic registration order.
func (r *SecuritySettingsRegistry) AssessAll(ctx context.Context, client *github.Client, config Config, info *RepoInfo) []AssessmentResult {
	if info != nil {
		info.EnsureSnapshot()
	}

	type indexedResult struct {
		idx    int
		result AssessmentResult
	}

	results := make([]AssessmentResult, len(r.order))
	ch := make(chan indexedResult, len(r.order))

	var wg sync.WaitGroup
	for i, name := range r.order {
		wg.Add(1)
		go func(idx int, n string) {
			defer wg.Done()
			ch <- indexedResult{idx: idx, result: r.assessOne(ctx, client, config, info, n)}
		}(i, name)
	}

	wg.Wait()
	close(ch)

	for ir := range ch {
		results[ir.idx] = ir.result
	}
	return results
}

// assessOne evaluates a single setting, enforcing scope and plan/visibility gates.
func (r *SecuritySettingsRegistry) assessOne(ctx context.Context, client *github.Client, config Config, info *RepoInfo, name string) AssessmentResult {
	manager, exists := r.settings[name]
	if !exists {
		return AssessmentResult{
			Name:   name,
			Status: StatusError,
			Detail: "setting not registered",
		}
	}

	setting := manager.GetSetting()
	base := AssessmentResult{
		Name:        setting.Name,
		Description: setting.Description,
		Severity:    setting.Severity,
	}

	if r.token != nil {
		for _, scope := range setting.RequiredScopes {
			if !r.token.HasScope(scope) {
				base.Status = StatusSkipped
				base.Detail = fmt.Sprintf("token missing required scope: %s", scope)
				return base
			}
		}
	}

	if setting.IsAvailable != nil {
		avail, reason := setting.IsAvailable(info)
		if !avail {
			base.Status = StatusSkipped
			base.Detail = reason
			return base
		}
	}

	value := manager.GetValue(ctx, client, config, info)
	if value.Error != nil {
		if reason, ok := isPlanGatedAPIError(value.Error); ok {
			base.Status = StatusSkipped
			base.Detail = reason
			return base
		}
		base.Status = StatusError
		base.Detail = value.Error.Error()
		return base
	}

	if value.Skipped {
		base.Status = StatusSkipped
		if value.Detail != "" {
			base.Detail = value.Detail
		} else {
			base.Detail = "not applicable"
		}
		return base
	}

	if value.Enabled {
		base.Status = StatusPass
		if value.Detail != "" {
			base.Detail = value.Detail
		} else {
			base.Detail = "enabled"
		}
	} else {
		base.Status = StatusFail
		if value.Detail != "" {
			base.Detail = value.Detail
		} else {
			base.Detail = "not enabled"
		}
		if config.DryRun && setting.RemediationAction != "" {
			base.PlannedAction = setting.RemediationAction
		}
	}
	return base
}

// ApplyAll remediates failing checks sequentially in dependency order, resets
// the shared snapshot only after mutations, and re-runs AssessAll to verify live
// convergence (Including newly bootstrapped classic branch protection when an
// earlier check created it on a partial-ruleset repository).
func (r *SecuritySettingsRegistry) ApplyAll(ctx context.Context, client *github.Client, config Config, info *RepoInfo) []AssessmentResult {
	initial := r.AssessAll(ctx, client, config, info)
	initialStatus := make(map[string]AssessmentStatus, len(initial))
	for _, res := range initial {
		initialStatus[res.Name] = res.Status
	}

	remediatedNames := make(map[string]bool)
	remediationErrors := make(map[string]error)
	snapshotDirty := false

	for _, name := range r.order {
		if err := ctx.Err(); err != nil {
			remediationErrors[name] = err
			break
		}
		status := initialStatus[name]
		// Also re-check enforce_admins if an earlier step newly created classic branch
		// protection during this ApplyAll pass (even if enforce_admins initially passed via ruleset).
		if status != StatusFail && (name != "enforce_admins" || len(remediatedNames) == 0) {
			continue
		}
		manager, ok := r.settings[name]
		if !ok {
			continue
		}

		if snapshotDirty {
			if info != nil {
				info.ResetSnapshot()
			}
			snapshotDirty = false
		}

		if len(remediatedNames) > 0 {
			liveVal := manager.GetValue(ctx, client, config, info)
			if liveVal.Error == nil && (liveVal.Enabled || liveVal.Skipped) {
				if status == StatusFail && liveVal.Enabled {
					remediatedNames[name] = true
				}
				continue
			}
		}

		err := manager.Enable(ctx, client, config, info)
		snapshotDirty = true
		if err != nil {
			remediationErrors[name] = err
		} else {
			remediatedNames[name] = true
		}
	}

	if info != nil {
		info.ResetSnapshot()
	}
	verified := r.AssessAll(ctx, client, config, info)
	for i := range verified {
		name := verified[i].Name
		if err, failed := remediationErrors[name]; failed {
			if reason, ok := isPlanGatedAPIError(err); ok {
				verified[i].Status = StatusSkipped
				verified[i].Detail = reason
				continue
			}
			verified[i].Status = StatusError
			verified[i].Detail = fmt.Sprintf("remediation failed: %v", err)
			continue
		}
		if remediatedNames[name] && verified[i].Status == StatusPass {
			if verified[i].Detail == "enabled" {
				verified[i].Detail = "remediated"
			} else {
				verified[i].Detail = fmt.Sprintf("remediated (%s)", verified[i].Detail)
			}
		}
	}

	return verified
}
