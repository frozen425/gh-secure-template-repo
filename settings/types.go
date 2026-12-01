package settings

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/go-github/v93/github"

	applog "github.com/frozen425/gh-secure-template-repo/internal/log"
)

// Severity indicates how critical a security setting is.
type Severity int

const (
	SeverityCritical Severity = iota
	SeverityHigh
	SeverityMedium
	SeverityLow
)

func (s Severity) String() string {
	switch s {
	case SeverityCritical:
		return "CRITICAL"
	case SeverityHigh:
		return "HIGH"
	case SeverityMedium:
		return "MEDIUM"
	case SeverityLow:
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

func (s *Severity) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	switch strings.ToUpper(raw) {
	case "CRITICAL":
		*s = SeverityCritical
	case "HIGH":
		*s = SeverityHigh
	case "MEDIUM":
		*s = SeverityMedium
	case "LOW":
		*s = SeverityLow
	default:
		return fmt.Errorf("unknown severity: %q", raw)
	}
	return nil
}

// SecuritySettingType represents the category of a security setting.
type SecuritySettingType int

const (
	SecurityTypeBranchProtection SecuritySettingType = iota
	SecurityTypeRuleset
	SecurityTypeRepoSetting
	SecurityTypeSecurityFeature
)

func (t SecuritySettingType) String() string {
	switch t {
	case SecurityTypeBranchProtection:
		return "Branch Protection"
	case SecurityTypeRuleset:
		return "Ruleset"
	case SecurityTypeRepoSetting:
		return "Repository Setting"
	case SecurityTypeSecurityFeature:
		return "Security Feature"
	default:
		return "Unknown"
	}
}

// SecuritySettingVisibility represents repository visibility requirements.
type SecuritySettingVisibility int

const (
	VisibilityAny SecuritySettingVisibility = iota
	VisibilityPublicOnly
	VisibilityPrivateOnly
)

func (v SecuritySettingVisibility) String() string {
	switch v {
	case VisibilityAny:
		return "Any"
	case VisibilityPublicOnly:
		return "Public Only"
	case VisibilityPrivateOnly:
		return "Private Only"
	default:
		return "Unknown"
	}
}

// SecuritySettingPlan represents billing plan requirements.
type SecuritySettingPlan int

const (
	PlanAny SecuritySettingPlan = iota
	PlanFree
	PlanTeam
	PlanPro
	PlanEnterprise
)

func (p SecuritySettingPlan) String() string {
	switch p {
	case PlanAny:
		return "Any"
	case PlanFree:
		return "Free"
	case PlanTeam:
		return "Team"
	case PlanPro:
		return "Pro"
	case PlanEnterprise:
		return "Enterprise"
	default:
		return "Unknown"
	}
}

// SecuritySetting describes metadata and gating rules for a check.
type SecuritySetting struct {
	Name              string
	Description       string
	RemediationAction string
	Type              SecuritySettingType
	Visibility        SecuritySettingVisibility
	Plan              SecuritySettingPlan
	Severity          Severity
	RequiredScopes    []string
	IsAvailable       func(info *RepoInfo) (bool, string)
}

// SecuritySettingValue represents the current state of a security setting.
type SecuritySettingValue struct {
	Enabled bool
	Skipped bool   // True when runtime API inspection determines the feature is N/A or uninspectable
	Detail  string // Optional human-readable detail overriding generic enabled/not enabled
	Value   any
	Error   error
}

// AssessmentStatus is the outcome of a single security check.
type AssessmentStatus int

const (
	StatusPass AssessmentStatus = iota
	StatusFail
	StatusError
	StatusSkipped
)

func (s AssessmentStatus) String() string {
	switch s {
	case StatusPass:
		return "PASS"
	case StatusFail:
		return "FAIL"
	case StatusError:
		return "ERROR"
	case StatusSkipped:
		return "SKIP"
	default:
		return "UNKNOWN"
	}
}

func (s AssessmentStatus) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

func (s *AssessmentStatus) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	switch strings.ToUpper(raw) {
	case "PASS":
		*s = StatusPass
	case "FAIL":
		*s = StatusFail
	case "ERROR":
		*s = StatusError
	case "SKIP":
		*s = StatusSkipped
	default:
		return fmt.Errorf("unknown assessment status: %q", raw)
	}
	return nil
}

// AssessmentResult captures the outcome of evaluating one security setting.
type AssessmentResult struct {
	Name          string           `json:"name"`
	Description   string           `json:"description"`
	Severity      Severity         `json:"severity"`
	Status        AssessmentStatus `json:"status"`
	Detail        string           `json:"detail"`
	PlannedAction string           `json:"planned_action,omitempty"`
}

// SecuritySettingManager defines methods for assessing and remediating a setting.
type SecuritySettingManager interface {
	GetSetting() SecuritySetting
	GetValue(ctx context.Context, client *github.Client, config Config, info *RepoInfo) SecuritySettingValue
	Enable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error
	Disable(ctx context.Context, client *github.Client, config Config, info *RepoInfo) error
}

// RepoInfo holds repository metadata, plan capabilities, and a goroutine-safe shared API snapshot.
type RepoInfo struct {
	IsOrg            bool
	IsPrivate        bool
	IsPro            bool
	IsEnterprise     bool
	HasGHAS          bool
	PlanName         string
	OrgPlan          string
	HasIssues        bool
	HasProjects      bool
	HasWiki          bool
	DefaultBranch    string
	AllowSquashMerge bool
	AllowMergeCommit bool
	AllowRebaseMerge bool

	snapPtr atomic.Pointer[RepoSnapshot]
}

// DefaultBranchName returns the trimmed default branch name, or "" when info is nil.
func (info *RepoInfo) DefaultBranchName() string {
	if info == nil {
		return ""
	}
	return strings.TrimSpace(info.DefaultBranch)
}

// IsOrgRepo reports whether the repository belongs to a GitHub Organization.
func (info *RepoInfo) IsOrgRepo() bool {
	return info != nil && info.IsOrg
}

// SetSnapshot atomically installs snap as the shared RepoSnapshot on info.
func (info *RepoInfo) SetSnapshot(snap *RepoSnapshot) {
	if info != nil {
		info.snapPtr.Store(snap)
	}
}

// EnsureSnapshot atomically initializes and returns the shared RepoSnapshot.
func (info *RepoInfo) EnsureSnapshot() *RepoSnapshot {
	if info == nil {
		return NewRepoSnapshot(nil)
	}
	if cur := info.snapPtr.Load(); cur != nil {
		return cur
	}
	seed := NewRepoSnapshot(nil)
	if info.snapPtr.CompareAndSwap(nil, seed) {
		return seed
	}
	return info.snapPtr.Load()
}

// ResetSnapshot atomically installs a fresh empty RepoSnapshot (used after mutations).
func (info *RepoInfo) ResetSnapshot() {
	if info != nil {
		fresh := NewRepoSnapshot(nil)
		info.snapPtr.Store(fresh)
	}
}

// EffectivePlan returns OrgPlan for organization repos, or PlanName for user repos.
func (info *RepoInfo) EffectivePlan() string {
	if info == nil {
		return ""
	}
	if info.IsOrg {
		return info.OrgPlan
	}
	return info.PlanName
}

// branchProtectionAvailable checks whether branch protection / rulesets can run
// against the repository's default branch, visibility, and governing billing plan.
func branchProtectionAvailable(info *RepoInfo) (bool, string) {
	if info == nil {
		return false, "repository metadata unavailable"
	}
	if info.DefaultBranchName() == "" {
		return false, "repository has no default branch (empty or uninitialized repository)"
	}
	if info.IsPrivate && !info.IsPro && !info.IsEnterprise && strings.EqualFold(info.EffectivePlan(), "free") {
		return false, "branch protection on private repositories requires GitHub Pro, Team, or Enterprise"
	}
	return true, ""
}

// ghasFeatureAvailable checks whether a GHAS-gated security feature can run on the repository.
func ghasFeatureAvailable(info *RepoInfo) (bool, string) {
	if info == nil {
		return true, ""
	}
	if info.IsPrivate && !info.IsEnterprise && !info.HasGHAS {
		return false, "requires public repo or GitHub Advanced Security (repo is private)"
	}
	return true, ""
}

// Config holds CLI configuration options for gh-secure.
type Config struct {
	Owner       string
	Name        string
	ForceUpdate bool
	Debug       bool
	DryRun      bool
	Assess      bool // run assessment (default mode)
	Apply       bool // apply remediation to failing checks
	JSONOutput  bool // output results as JSON

	// Configurable check parameters.
	MinReviewers      int      // minimum required approving PR reviewers (default: 1)
	RequiredChecks    []string // status check contexts that must pass (default: none)
	RequireCodeOwners bool     // require code owner reviews (default: false)

	// Raw CLI string for RequiredChecks before splitting.
	RawRequiredChecks string

	// Optional poll interval when waiting on 202 Accepted CodeQL default setup.
	CodeScanningPollInterval time.Duration
}

// Ensure Logger interface is satisfied by StdLogger.
var _ applog.Logger = (*applog.StdLogger)(nil)
