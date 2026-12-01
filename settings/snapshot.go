package settings

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/google/go-github/v93/github"
)

const maxRulesPaginationPages = 50

// isPlanGatedAPIError detects GitHub 403 / 422 billing, visibility, GHAS, or
// language-support gating responses so checks degrade to SKIP instead of surfacing
// false operational API errors.
func isPlanGatedAPIError(err error) (string, bool) {
	var ghErr *github.ErrorResponse
	if !errors.As(err, &ghErr) || ghErr.Response == nil {
		return "", false
	}
	code := ghErr.Response.StatusCode
	if code != http.StatusForbidden && code != http.StatusUnprocessableEntity {
		return "", false
	}

	msg := strings.ToLower(ghErr.Message)
	switch {
	case strings.Contains(msg, "upgrade to github") || strings.Contains(msg, "make this repository public"):
		return "requires public repository or paid GitHub plan (Pro/Team/Enterprise)", true
	case strings.Contains(msg, "advanced security must be enabled") || strings.Contains(msg, "code security must be enabled"):
		return "requires GitHub Advanced Security enabled on this repository", true
	case strings.Contains(msg, "cannot analyze") ||
		strings.Contains(msg, "no supported languages") ||
		strings.Contains(msg, "codeql is not supported") ||
		strings.Contains(msg, "default setup cannot be configured"):
		return "CodeQL default setup is not supported for this repository's languages or configuration", true
	case strings.Contains(msg, "actions is disabled") || strings.Contains(msg, "github actions is disabled"):
		return "GitHub Actions is disabled on this repository", true
	default:
		return "", false
	}
}

type repoCall struct {
	done chan struct{}
	repo *github.Repository
	err  error
}

type protCall struct {
	done       chan struct{}
	protection *github.Protection
	notFound   bool
	err        error
}

type rulesCall struct {
	done  chan struct{}
	rules *github.BranchRules
	err   error
}

type govRulesetsCall struct {
	done          chan struct{}
	rulesets      []*github.RepositoryRuleset
	uninspectable bool
	err           error
}

// RepoSnapshot coalesces concurrent in-flight GitHub API reads and memoizes
// results across an assessment pass, keyed by repository and branch, without
// poisoning the cache on caller context cancellations.
type RepoSnapshot struct {
	mu          sync.Mutex
	seedRepo    *github.Repository
	repos       map[string]*repoCall
	protections map[string]*protCall
	branchRules map[string]*rulesCall
	govRulesets map[string]*govRulesetsCall
}

// NewRepoSnapshot constructs a snapshot optionally pre-seeded with a *github.Repository.
func NewRepoSnapshot(seedRepo *github.Repository) *RepoSnapshot {
	s := &RepoSnapshot{
		seedRepo:    seedRepo,
		repos:       make(map[string]*repoCall),
		protections: make(map[string]*protCall),
		branchRules: make(map[string]*rulesCall),
		govRulesets: make(map[string]*govRulesetsCall),
	}
	if seedRepo != nil && seedRepo.GetOwner().GetLogin() != "" && seedRepo.GetName() != "" {
		done := make(chan struct{})
		close(done)
		key := strings.ToLower(seedRepo.GetOwner().GetLogin() + "/" + seedRepo.GetName())
		s.repos[key] = &repoCall{done: done, repo: seedRepo}
	}
	return s
}

func isCallerContextError(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	return ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// GetRepo returns the cached *github.Repository for owner/name or fetches it once.
func (s *RepoSnapshot) GetRepo(ctx context.Context, client *github.Client, owner, name string) (*github.Repository, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := strings.ToLower(owner + "/" + name)

	s.mu.Lock()
	if call, ok := s.repos[key]; ok {
		s.mu.Unlock()
		select {
		case <-call.done:
			return call.repo, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if s.seedRepo != nil && s.seedRepo.GetOwner().GetLogin() == "" && s.seedRepo.GetName() == "" {
		seed := s.seedRepo
		s.mu.Unlock()
		return seed, nil
	}
	call := &repoCall{done: make(chan struct{})}
	s.repos[key] = call
	s.mu.Unlock()

	repo, _, err := client.Repositories.Get(ctx, owner, name)
	if isCallerContextError(ctx, err) {
		s.mu.Lock()
		delete(s.repos, key)
		s.mu.Unlock()
	}
	call.repo = repo
	call.err = err
	close(call.done)
	return repo, err
}

// GetProtection returns the cached branch protection resource for owner/name/branch.
// When no classic branch protection is configured (HTTP 404), notFound is true and err is nil.
func (s *RepoSnapshot) GetProtection(ctx context.Context, client *github.Client, owner, name, branch string) (*github.Protection, bool, error) {
	branch = strings.TrimSpace(branch)
	if branch == "" {
		return nil, true, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	key := strings.ToLower(owner + "/" + name + "\x00" + branch)

	s.mu.Lock()
	if call, ok := s.protections[key]; ok {
		s.mu.Unlock()
		select {
		case <-call.done:
			return call.protection, call.notFound, call.err
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
	call := &protCall{done: make(chan struct{})}
	s.protections[key] = call
	s.mu.Unlock()

	p, resp, err := client.Repositories.GetBranchProtection(ctx, owner, name, branch)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			call.notFound = true
		} else {
			if isCallerContextError(ctx, err) {
				s.mu.Lock()
				delete(s.protections, key)
				s.mu.Unlock()
			}
			call.err = err
		}
	} else {
		call.protection = p
	}
	close(call.done)
	return call.protection, call.notFound, call.err
}

// GetBranchRules returns aggregated effective Repository/Organization Ruleset rules
// targeting branch across all pages. HTTP 404 or 501 (test mocks or GHE versions
// without rulesets) returns (nil, nil), whereas 403/5xx errors are propagated.
func (s *RepoSnapshot) GetBranchRules(ctx context.Context, client *github.Client, owner, name, branch string) (*github.BranchRules, error) {
	branch = strings.TrimSpace(branch)
	if branch == "" {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := strings.ToLower(owner + "/" + name + "\x00" + branch)

	s.mu.Lock()
	if call, ok := s.branchRules[key]; ok {
		s.mu.Unlock()
		select {
		case <-call.done:
			return call.rules, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &rulesCall{done: make(chan struct{})}
	s.branchRules[key] = call
	s.mu.Unlock()

	opts := &github.ListOptions{PerPage: 100}
	var merged *github.BranchRules
	for range maxRulesPaginationPages {
		pageRules, resp, err := client.Repositories.ListRulesForBranch(ctx, owner, name, branch, opts)
		if err != nil {
			if resp != nil && (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNotImplemented) {
				close(call.done)
				return nil, nil
			}
			if isCallerContextError(ctx, err) {
				s.mu.Lock()
				delete(s.branchRules, key)
				s.mu.Unlock()
			}
			call.err = err
			close(call.done)
			return nil, err
		}

		merged = appendBranchRules(merged, pageRules)
		if resp == nil || resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}

	call.rules = merged
	close(call.done)
	return merged, nil
}

// GetGoverningRulesets hydrates the exact Repository/Organization Rulesets that
// govern branch (by extracting RulesetIDs from GetBranchRules), never inspecting
// unrelated tag/branch rulesets and never falling back to unhydrated summaries.
func (s *RepoSnapshot) GetGoverningRulesets(ctx context.Context, client *github.Client, owner, name, branch string) ([]*github.RepositoryRuleset, bool, error) {
	branch = strings.TrimSpace(branch)
	if branch == "" {
		return nil, false, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	key := strings.ToLower(owner + "/" + name + "\x00" + branch)

	s.mu.Lock()
	if call, ok := s.govRulesets[key]; ok {
		s.mu.Unlock()
		select {
		case <-call.done:
			return slices.Clone(call.rulesets), call.uninspectable, call.err
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
	call := &govRulesetsCall{done: make(chan struct{})}
	s.govRulesets[key] = call
	s.mu.Unlock()

	rules, err := s.GetBranchRules(ctx, client, owner, name, branch)
	if err != nil {
		if isCallerContextError(ctx, err) {
			s.mu.Lock()
			delete(s.govRulesets, key)
			s.mu.Unlock()
		}
		call.err = err
		close(call.done)
		return nil, false, err
	}
	ids := governingRulesetIDs(rules)
	if len(ids) == 0 {
		close(call.done)
		return nil, false, nil
	}

	hydrated := make([]*github.RepositoryRuleset, 0, len(ids))
	for _, id := range ids {
		full, resp, gErr := client.Repositories.GetRuleset(ctx, owner, name, id, true)
		if gErr != nil {
			if isCallerContextError(ctx, gErr) {
				s.mu.Lock()
				delete(s.govRulesets, key)
				s.mu.Unlock()
				call.err = gErr
				close(call.done)
				return nil, false, gErr
			}
			if resp != nil && (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound) {
				call.uninspectable = true
				close(call.done)
				return nil, true, nil
			}
			call.err = gErr
			close(call.done)
			return nil, false, gErr
		}
		if full == nil {
			call.uninspectable = true
			close(call.done)
			return nil, true, nil
		}
		hydrated = append(hydrated, full)
	}

	call.rulesets = hydrated
	close(call.done)
	return slices.Clone(hydrated), false, nil
}

func appendBranchRules(dst, src *github.BranchRules) *github.BranchRules {
	if src == nil {
		return dst
	}
	if dst == nil {
		dst = &github.BranchRules{}
	}
	dst.Creation = append(dst.Creation, src.Creation...)
	dst.Update = append(dst.Update, src.Update...)
	dst.Deletion = append(dst.Deletion, src.Deletion...)
	dst.RequiredLinearHistory = append(dst.RequiredLinearHistory, src.RequiredLinearHistory...)
	dst.MergeQueue = append(dst.MergeQueue, src.MergeQueue...)
	dst.RequiredDeployments = append(dst.RequiredDeployments, src.RequiredDeployments...)
	dst.RequiredSignatures = append(dst.RequiredSignatures, src.RequiredSignatures...)
	dst.PullRequest = append(dst.PullRequest, src.PullRequest...)
	dst.RequiredStatusChecks = append(dst.RequiredStatusChecks, src.RequiredStatusChecks...)
	dst.NonFastForward = append(dst.NonFastForward, src.NonFastForward...)
	dst.CommitMessagePattern = append(dst.CommitMessagePattern, src.CommitMessagePattern...)
	dst.CommitAuthorEmailPattern = append(dst.CommitAuthorEmailPattern, src.CommitAuthorEmailPattern...)
	dst.CommitterEmailPattern = append(dst.CommitterEmailPattern, src.CommitterEmailPattern...)
	dst.BranchNamePattern = append(dst.BranchNamePattern, src.BranchNamePattern...)
	dst.TagNamePattern = append(dst.TagNamePattern, src.TagNamePattern...)
	dst.Workflows = append(dst.Workflows, src.Workflows...)
	dst.CodeScanning = append(dst.CodeScanning, src.CodeScanning...)
	dst.CopilotCodeReview = append(dst.CopilotCodeReview, src.CopilotCodeReview...)
	dst.FileExtensionRestriction = append(dst.FileExtensionRestriction, src.FileExtensionRestriction...)
	dst.FilePathRestriction = append(dst.FilePathRestriction, src.FilePathRestriction...)
	dst.MaxFilePathLength = append(dst.MaxFilePathLength, src.MaxFilePathLength...)
	dst.MaxFileSize = append(dst.MaxFileSize, src.MaxFileSize...)
	return dst
}

func governingRulesetIDs(rules *github.BranchRules) []int64 {
	if rules == nil {
		return nil
	}
	seen := make(map[int64]bool)
	var ids []int64
	addID := func(id int64) {
		if id != 0 && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	addMeta := func(list []*github.BranchRuleMetadata) {
		for _, m := range list {
			if m != nil {
				addID(m.RulesetID)
			}
		}
	}
	addPattern := func(list []*github.PatternBranchRule) {
		for _, r := range list {
			if r != nil {
				addID(r.RulesetID)
			}
		}
	}

	addMeta(rules.Creation)
	addMeta(rules.Deletion)
	addMeta(rules.RequiredLinearHistory)
	addMeta(rules.RequiredSignatures)
	addMeta(rules.NonFastForward)
	addPattern(rules.CommitMessagePattern)
	addPattern(rules.CommitAuthorEmailPattern)
	addPattern(rules.CommitterEmailPattern)
	addPattern(rules.BranchNamePattern)
	for _, r := range rules.Update {
		if r != nil {
			addID(r.RulesetID)
		}
	}
	for _, r := range rules.MergeQueue {
		if r != nil {
			addID(r.RulesetID)
		}
	}
	for _, r := range rules.RequiredDeployments {
		if r != nil {
			addID(r.RulesetID)
		}
	}
	for _, r := range rules.PullRequest {
		if r != nil {
			addID(r.RulesetID)
		}
	}
	for _, r := range rules.RequiredStatusChecks {
		if r != nil {
			addID(r.RulesetID)
		}
	}
	for _, r := range rules.Workflows {
		if r != nil {
			addID(r.RulesetID)
		}
	}
	for _, r := range rules.CodeScanning {
		if r != nil {
			addID(r.RulesetID)
		}
	}
	for _, r := range rules.CopilotCodeReview {
		if r != nil {
			addID(r.RulesetID)
		}
	}
	for _, r := range rules.FileExtensionRestriction {
		if r != nil {
			addID(r.RulesetID)
		}
	}
	for _, r := range rules.FilePathRestriction {
		if r != nil {
			addID(r.RulesetID)
		}
	}
	for _, r := range rules.MaxFilePathLength {
		if r != nil {
			addID(r.RulesetID)
		}
	}
	for _, r := range rules.MaxFileSize {
		if r != nil {
			addID(r.RulesetID)
		}
	}
	return ids
}

// hasAnyEffectiveBranchRule reports whether rules contains at least one active branch rule.
func hasAnyEffectiveBranchRule(rules *github.BranchRules) bool {
	return len(governingRulesetIDs(rules)) > 0 ||
		(rules != nil && (len(rules.Creation) > 0 ||
			len(rules.Update) > 0 ||
			len(rules.Deletion) > 0 ||
			len(rules.RequiredLinearHistory) > 0 ||
			len(rules.MergeQueue) > 0 ||
			len(rules.RequiredDeployments) > 0 ||
			len(rules.RequiredSignatures) > 0 ||
			len(rules.PullRequest) > 0 ||
			len(rules.RequiredStatusChecks) > 0 ||
			len(rules.NonFastForward) > 0 ||
			len(rules.CodeScanning) > 0))
}
