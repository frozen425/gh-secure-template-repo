package settings

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/go-github/v93/github"
)

// protectionToRequest converts an existing *github.Protection into a full
// *github.ProtectionRequest without dropping unrelated branch protection controls.
// Organization-only restriction fields (Restrictions, DismissalRestrictions,
// BypassPullRequestAllowances) are copied only when isOrg is true so personal
// or transferred repositories never trigger HTTP 422 validation errors.
func protectionToRequest(p *github.Protection, isOrg bool) *github.ProtectionRequest {
	req := &github.ProtectionRequest{}
	if p == nil {
		return req
	}

	if sc := p.GetRequiredStatusChecks(); sc != nil {
		checks := extractRequiredStatusChecks(sc)
		req.RequiredStatusChecks = &github.RequiredStatusChecks{
			Strict: sc.Strict,
			Checks: &checks,
		}
	}

	if ea := p.GetEnforceAdmins(); ea != nil {
		req.EnforceAdmins = ea.Enabled
	}

	if pr := p.GetRequiredPullRequestReviews(); pr != nil {
		rr := &github.PullRequestReviewsEnforcementRequest{
			RequiredApprovingReviewCount: pr.RequiredApprovingReviewCount,
			DismissStaleReviews:          pr.DismissStaleReviews,
			RequireCodeOwnerReviews:      pr.RequireCodeOwnerReviews,
			RequireLastPushApproval:      new(pr.RequireLastPushApproval),
		}
		if isOrg {
			if dr := pr.GetDismissalRestrictions(); dr != nil {
				rr.DismissalRestrictionsRequest = toDismissalRestrictionsRequest(dr)
			}
			if bp := pr.GetBypassPullRequestAllowances(); bp != nil {
				rr.BypassPullRequestAllowancesRequest = toBypassAllowancesRequest(bp)
			}
		}
		req.RequiredPullRequestReviews = rr
	}

	if isOrg {
		if restr := p.GetRestrictions(); restr != nil {
			req.Restrictions = toBranchRestrictionsRequest(restr)
		}
	}

	if rlh := p.GetRequireLinearHistory(); rlh != nil {
		req.RequireLinearHistory = new(rlh.GetEnabled())
	}
	if afp := p.GetAllowForcePushes(); afp != nil {
		req.AllowForcePushes = new(afp.GetEnabled())
	}
	if ad := p.GetAllowDeletions(); ad != nil {
		req.AllowDeletions = new(ad.GetEnabled())
	}
	if rcr := p.GetRequiredConversationResolution(); rcr != nil {
		req.RequiredConversationResolution = new(rcr.GetEnabled())
	}
	if bc := p.GetBlockCreations(); bc != nil {
		req.BlockCreations = new(bc.GetEnabled())
	}
	if lb := p.GetLockBranch(); lb != nil {
		req.LockBranch = new(lb.GetEnabled())
	}
	if afs := p.GetAllowForkSyncing(); afs != nil {
		req.AllowForkSyncing = new(afs.GetEnabled())
	}

	return req
}

// upsertBranchProtection performs a lossless read-modify-write update on classic
// branch protection, bootstrapping a safe baseline ProtectionRequest when classic
// protection does not yet exist (HTTP 404, including on partial-ruleset repos).
func upsertBranchProtection(
	ctx context.Context,
	client *github.Client,
	owner, name string,
	info *RepoInfo,
	mutate func(*github.ProtectionRequest),
) error {
	branch := info.DefaultBranchName()
	if branch == "" {
		return errors.New("repository has no default branch (empty or uninitialized repository)")
	}
	isOrg := info.IsOrgRepo()

	existing, resp, err := client.Repositories.GetBranchProtection(ctx, owner, name, branch)
	if err != nil && (resp == nil || resp.StatusCode != http.StatusNotFound) {
		return fmt.Errorf("reading existing branch protection: %w", err)
	}

	var req *github.ProtectionRequest
	if existing != nil {
		req = protectionToRequest(existing, isOrg)
	} else {
		req = &github.ProtectionRequest{
			AllowForcePushes: new(false),
			AllowDeletions:   new(false),
		}
	}

	mutate(req)

	_, uResp, uErr := client.Repositories.UpdateBranchProtection(ctx, owner, name, branch, req)
	if uErr != nil && uResp != nil && uResp.StatusCode == http.StatusNotFound {
		var ghErr *github.ErrorResponse
		if errors.As(uErr, &ghErr) && strings.Contains(strings.ToLower(ghErr.Message), "branch not found") {
			return fmt.Errorf("default branch %q has no commits yet; push an initial commit before enabling branch protection", branch)
		}
	}
	return uErr
}

func extractRequiredStatusChecks(sc *github.RequiredStatusChecks) []*github.RequiredStatusCheck {
	out := make([]*github.RequiredStatusCheck, 0)
	if sc == nil {
		return out
	}
	seen := make(map[string]bool)
	if sc.Checks != nil {
		for _, c := range *sc.Checks {
			if c == nil || c.Context == "" || seen[c.Context] {
				continue
			}
			seen[c.Context] = true
			cp := *c
			out = append(out, &cp)
		}
	}
	if sc.Contexts != nil {
		for _, ctxName := range *sc.Contexts {
			if ctxName == "" || seen[ctxName] {
				continue
			}
			seen[ctxName] = true
			out = append(out, &github.RequiredStatusCheck{Context: ctxName})
		}
	}
	return out
}

func toBranchRestrictionsRequest(r *github.BranchRestrictions) *github.BranchRestrictionsRequest {
	if r == nil {
		return nil
	}
	users := make([]string, 0, len(r.GetUsers()))
	for _, u := range r.GetUsers() {
		if login := u.GetLogin(); login != "" {
			users = append(users, login)
		}
	}
	teams := make([]string, 0, len(r.GetTeams()))
	for _, t := range r.GetTeams() {
		if slug := t.GetSlug(); slug != "" {
			teams = append(teams, slug)
		}
	}
	apps := make([]string, 0, len(r.GetApps()))
	for _, a := range r.GetApps() {
		if slug := a.GetSlug(); slug != "" {
			apps = append(apps, slug)
		}
	}
	return &github.BranchRestrictionsRequest{
		Users: users,
		Teams: teams,
		Apps:  apps,
	}
}

func toDismissalRestrictionsRequest(dr *github.DismissalRestrictions) *github.DismissalRestrictionsRequest {
	if dr == nil {
		return nil
	}
	users := make([]string, 0, len(dr.GetUsers()))
	for _, u := range dr.GetUsers() {
		if login := u.GetLogin(); login != "" {
			users = append(users, login)
		}
	}
	teams := make([]string, 0, len(dr.GetTeams()))
	for _, t := range dr.GetTeams() {
		if slug := t.GetSlug(); slug != "" {
			teams = append(teams, slug)
		}
	}
	apps := make([]string, 0, len(dr.GetApps()))
	for _, a := range dr.GetApps() {
		if slug := a.GetSlug(); slug != "" {
			apps = append(apps, slug)
		}
	}
	return &github.DismissalRestrictionsRequest{
		Users: &users,
		Teams: &teams,
		Apps:  &apps,
	}
}

func toBypassAllowancesRequest(bp *github.BypassPullRequestAllowances) *github.BypassPullRequestAllowancesRequest {
	if bp == nil {
		return nil
	}
	users := make([]string, 0, len(bp.GetUsers()))
	for _, u := range bp.GetUsers() {
		if login := u.GetLogin(); login != "" {
			users = append(users, login)
		}
	}
	teams := make([]string, 0, len(bp.GetTeams()))
	for _, t := range bp.GetTeams() {
		if slug := t.GetSlug(); slug != "" {
			teams = append(teams, slug)
		}
	}
	apps := make([]string, 0, len(bp.GetApps()))
	for _, a := range bp.GetApps() {
		if slug := a.GetSlug(); slug != "" {
			apps = append(apps, slug)
		}
	}
	return &github.BypassPullRequestAllowancesRequest{
		Users: users,
		Teams: teams,
		Apps:  apps,
	}
}

// updatePRReviewEnforcement performs a lossless read-modify-write update on pull
// request review enforcement. When createIfMissing is false (used by Disable) and
// no PR review rule exists, it returns nil without enabling PR reviews. When
// classic branch protection itself does not yet exist (404, e.g. partial-ruleset
// repositories), it seamlessly bootstraps classic protection via upsertBranchProtection.
func updatePRReviewEnforcement(
	ctx context.Context,
	client *github.Client,
	owner, name string,
	info *RepoInfo,
	minDefault int,
	createIfMissing bool,
	mutate func(*github.PullRequestReviewsEnforcementUpdate),
) error {
	branch := info.DefaultBranchName()
	if branch == "" {
		return errors.New("repository has no default branch (empty or uninitialized repository)")
	}
	isOrg := info.IsOrgRepo()

	existing, resp, err := client.Repositories.GetPullRequestReviewEnforcement(ctx, owner, name, branch)
	if err != nil {
		if resp == nil || resp.StatusCode != http.StatusNotFound {
			return fmt.Errorf("reading existing pull request review enforcement: %w", err)
		}
		if !createIfMissing {
			return nil
		}
	}

	if minDefault < 1 {
		minDefault = 1
	}

	req := &github.PullRequestReviewsEnforcementUpdate{
		RequiredApprovingReviewCount: minDefault,
	}
	if existing != nil {
		req.RequiredApprovingReviewCount = existing.RequiredApprovingReviewCount
		req.DismissStaleReviews = new(existing.DismissStaleReviews)
		req.RequireCodeOwnerReviews = new(existing.RequireCodeOwnerReviews)
		req.RequireLastPushApproval = new(existing.RequireLastPushApproval)
		if isOrg {
			if dr := existing.GetDismissalRestrictions(); dr != nil {
				req.DismissalRestrictionsRequest = toDismissalRestrictionsRequest(dr)
			}
			if bp := existing.GetBypassPullRequestAllowances(); bp != nil {
				req.BypassPullRequestAllowancesRequest = toBypassAllowancesRequest(bp)
			}
		}
	}

	mutate(req)

	_, uResp, uErr := client.Repositories.UpdatePullRequestReviewEnforcement(ctx, owner, name, branch, req)
	if uErr != nil && uResp != nil && uResp.StatusCode == http.StatusNotFound && createIfMissing {
		// Classic branch protection does not exist yet (e.g. partial-ruleset repo):
		// bootstrap classic branch protection carrying this PR review requirement.
		return upsertBranchProtection(ctx, client, owner, name, info, func(pReq *github.ProtectionRequest) {
			pReq.RequiredPullRequestReviews = &github.PullRequestReviewsEnforcementRequest{
				RequiredApprovingReviewCount:       req.RequiredApprovingReviewCount,
				DismissStaleReviews:                req.GetDismissStaleReviews(),
				RequireCodeOwnerReviews:            req.GetRequireCodeOwnerReviews(),
				RequireLastPushApproval:            req.RequireLastPushApproval,
				DismissalRestrictionsRequest:       req.DismissalRestrictionsRequest,
				BypassPullRequestAllowancesRequest: req.BypassPullRequestAllowancesRequest,
			}
		})
	}
	return uErr
}
