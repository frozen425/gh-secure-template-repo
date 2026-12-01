package settings

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/google/go-github/v93/github"
)

// TokenCapabilities captures the permissions and billing plan info of the authenticated token.
type TokenCapabilities struct {
	Login         string
	Scopes        []string // parsed from X-OAuth-Scopes header (classic PAT / OAuth tokens)
	IsFineGrained bool     // true only when X-OAuth-Scopes header is absent (fine-grained PAT / GitHub App)
	PlanName      string   // user billing plan (free / pro / team / enterprise)
	OrgPlan       string   // organization billing plan when targeting an org repo
	IsPro         bool     // true for pro, team, or enterprise plans
	IsEnterprise  bool     // true for enterprise plans
}

// HasScope returns true if the token has the given OAuth scope (or a parent scope
// that implies it). For fine-grained PATs / GitHub Apps where X-OAuth-Scopes is
// omitted by GitHub, this returns true so per-endpoint HTTP status codes govern.
// A classic PAT with an empty X-OAuth-Scopes header has IsFineGrained == false and
// Scopes == nil, so HasScope accurately returns false.
func (t *TokenCapabilities) HasScope(scope string) bool {
	if t == nil {
		return true
	}
	if t.IsFineGrained {
		return true
	}
	for _, s := range t.Scopes {
		if s == scope {
			return true
		}
		if s == "repo" && isRepoSubScope(scope) {
			return true
		}
		if s == "admin:repo_hook" && (scope == "write:repo_hook" || scope == "read:repo_hook") {
			return true
		}
		if s == "admin:org" && (scope == "read:org" || scope == "write:org") {
			return true
		}
	}
	return false
}

func isRepoSubScope(scope string) bool {
	if strings.HasPrefix(scope, "repo:") {
		return true
	}
	switch scope {
	case "repo_deployment", "public_repo", "security_events":
		return true
	default:
		return false
	}
}

// DetectTokenCapabilities makes an authenticated /user call, gracefully handles
// GitHub App installation / Actions GITHUB_TOKEN 403 responses ("Resource not
// accessible by integration"), distinguishes zero-scope classic PATs from
// fine-grained tokens, and queries user/org billing plan metadata.
func DetectTokenCapabilities(ctx context.Context, client *github.Client, org string) (*TokenCapabilities, error) {
	user, resp, err := client.Users.Get(ctx, "")
	if err != nil {
		if isIntegrationUserEndpointForbidden(err, resp) {
			caps := &TokenCapabilities{
				Login:         "github-app[bot]",
				IsFineGrained: true,
			}
			if org != "" {
				EnrichOrgPlan(ctx, client, caps, org)
			}
			return caps, nil
		}
		return nil, err
	}

	caps := &TokenCapabilities{
		Login: user.GetLogin(),
	}

	if resp != nil && len(resp.Header.Values("X-OAuth-Scopes")) > 0 {
		raw := strings.Join(resp.Header.Values("X-OAuth-Scopes"), ",")
		for s := range strings.SplitSeq(raw, ",") {
			s = strings.TrimSpace(s)
			if s != "" {
				caps.Scopes = append(caps.Scopes, s)
			}
		}
	} else {
		caps.IsFineGrained = true
	}

	if plan := user.GetPlan(); plan != nil {
		caps.PlanName = strings.ToLower(plan.GetName())
	}
	applyPlanFlags(caps, caps.PlanName)

	if org != "" {
		EnrichOrgPlan(ctx, client, caps, org)
	}

	return caps, nil
}

func isIntegrationUserEndpointForbidden(err error, resp *github.Response) bool {
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		return false
	}
	if len(resp.Header.Values("X-OAuth-Scopes")) > 0 {
		return false
	}
	var ghErr *github.ErrorResponse
	if errors.As(err, &ghErr) {
		msg := strings.ToLower(ghErr.Message)
		return strings.Contains(msg, "resource not accessible by integration") ||
			(!strings.Contains(msg, "not accessible by personal access token") && strings.Contains(msg, "integration"))
	}
	return false
}

// EnrichOrgPlan queries organization billing plan metadata when the target repository
// belongs to an organization and updates caps.OrgPlan / IsPro / IsEnterprise,
// clearing any personal plan flags so org repositories never inherit personal Pro tiers.
func EnrichOrgPlan(ctx context.Context, client *github.Client, caps *TokenCapabilities, org string) {
	if caps == nil || org == "" || caps.OrgPlan != "" {
		return
	}
	// Reset personal plan flags before evaluating org entitlement.
	caps.IsPro = false
	caps.IsEnterprise = false

	orgObj, _, err := client.Organizations.Get(ctx, org)
	if err != nil || orgObj.GetPlan() == nil {
		return
	}
	caps.OrgPlan = strings.ToLower(orgObj.GetPlan().GetName())
	applyPlanFlags(caps, caps.OrgPlan)
}

func applyPlanFlags(caps *TokenCapabilities, planName string) {
	switch strings.ToLower(planName) {
	case "free":
		caps.IsPro = false
		caps.IsEnterprise = false
	case "pro", "team":
		caps.IsPro = true
		caps.IsEnterprise = false
	case "enterprise":
		caps.IsPro = true
		caps.IsEnterprise = true
	}
}
