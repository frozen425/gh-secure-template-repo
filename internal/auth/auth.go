package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"

	applog "github.com/frozen425/gh-secure-template-repo/internal/log"
)

// AuthSource describes where the resolved GitHub token came from.
type AuthSource string

const (
	SourceDeviceFlow AuthSource = "device flow (OAuth)"
	SourceEnvVar     AuthSource = "GITHUB_TOKEN env"
	SourceCached     AuthSource = "cached token"
	SourceGHCLI      AuthSource = "gh CLI"
)

// ghHandleRe validates GitHub usernames (including Enterprise Managed User '_' handles).
var ghHandleRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9_-]{0,37}[a-zA-Z0-9])?$`)

// ValidateGHUser trims and validates a GitHub account handle against flag/whitespace injection.
func ValidateGHUser(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if !ghHandleRe.MatchString(u) {
		return "", fmt.Errorf("invalid GitHub username %q", applog.SanitizeTerminal(raw))
	}
	return u, nil
}

// AuthResult holds the resolved token and its source.
type AuthResult struct {
	Token  string
	Source AuthSource
}

// ResolverOptions customizes token resolution dependencies for testing and CLI execution.
type ResolverOptions struct {
	Store       *TokenStore
	PromptOut   io.Writer
	Endpoints   DeviceFlowEndpoints
	MinPollWait time.Duration
	GHUser      string
	BrowserFn   func(string) error
	GHTokenFn   func(context.Context, string) (string, error)
}

func defaultResolverOptions() (ResolverOptions, error) {
	store, err := NewTokenStore()
	if err != nil {
		return ResolverOptions{}, err
	}
	return ResolverOptions{
		Store:     store,
		PromptOut: os.Stderr,
		Endpoints: defaultEndpoints(),
		BrowserFn: openBrowser,
		GHTokenFn: readGHCLIToken,
	}, nil
}

// ResolveToken determines the token to use based on precedence:
//  1. --login flag: run OAuth device flow, cache token, return it
//  2. --gh-user <user>: explicit GitHub CLI account (`gh auth token --user <user>`)
//  3. GITHUB_TOKEN environment variable
//  4. Cached token from <UserConfigDir>/gh-secure/token.json
//  5. Authenticated GitHub CLI (`gh auth token`) fallback when installed
//  6. Error with remediation instructions
func ResolveToken(ctx context.Context, logger applog.Logger, clientID string, forceLogin bool, ghUser ...string) (*AuthResult, error) {
	opts, err := defaultResolverOptions()
	if err != nil {
		return nil, err
	}
	if len(ghUser) > 0 {
		opts.GHUser = strings.TrimSpace(ghUser[0])
	}
	return ResolveTokenWithOptions(ctx, logger, clientID, forceLogin, opts)
}

// ResolveTokenWithOptions resolves authentication using explicit dependencies.
func ResolveTokenWithOptions(ctx context.Context, logger applog.Logger, clientID string, forceLogin bool, opts ResolverOptions) (*AuthResult, error) {
	if opts.Store == nil {
		store, err := NewTokenStore()
		if err != nil {
			return nil, err
		}
		opts.Store = store
	}
	if opts.PromptOut == nil {
		opts.PromptOut = os.Stderr
	}

	// 1. Interactive login via OAuth device flow.
	if forceLogin {
		if strings.TrimSpace(clientID) == "" {
			return nil, errors.New("--client-id is required for --login (register an OAuth App at https://github.com/settings/developers)")
		}

		token, err := runDeviceFlow(ctx, logger, opts, strings.TrimSpace(clientID))
		if err != nil {
			return nil, fmt.Errorf("device flow failed: %w", err)
		}

		if err := opts.Store.Save(token); err != nil {
			return nil, fmt.Errorf("caching token to %s: %w", opts.Store.Path(), err)
		}
		logger.Info("Token cached to %s", opts.Store.Path())

		return &AuthResult{Token: token.AccessToken, Source: SourceDeviceFlow}, nil
	}

	// 2. Explicit --gh-user selection via GitHub CLI.
	if strings.TrimSpace(opts.GHUser) != "" {
		ghUser, uErr := ValidateGHUser(opts.GHUser)
		if uErr != nil {
			return nil, uErr
		}
		fn := opts.GHTokenFn
		if fn == nil {
			fn = readGHCLIToken
		}
		ghToken, err := fn(ctx, ghUser)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve token from `gh auth token --user %s`: %w", ghUser, err)
		}
		ghToken = strings.TrimSpace(ghToken)
		if ghToken == "" {
			return nil, fmt.Errorf("empty token returned from `gh auth token --user %s`", ghUser)
		}
		return &AuthResult{Token: ghToken, Source: AuthSource(fmt.Sprintf("gh CLI (%s)", ghUser))}, nil
	}

	// 3. GITHUB_TOKEN environment variable.
	if envToken := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); envToken != "" {
		return &AuthResult{Token: envToken, Source: SourceEnvVar}, nil
	}

	// 4. Cached token from filesystem.
	cached, err := opts.Store.Load()
	if err != nil {
		logger.Warn("Error reading cached token: %v", err)
	}
	if cached != nil {
		return &AuthResult{Token: cached.AccessToken, Source: SourceCached}, nil
	}

	// 5. Optional fallback to active `gh auth token` when GitHub CLI is signed in.
	if opts.GHTokenFn != nil {
		if ghToken, ghErr := opts.GHTokenFn(ctx, ""); ghErr == nil && strings.TrimSpace(ghToken) != "" {
			return &AuthResult{Token: strings.TrimSpace(ghToken), Source: SourceGHCLI}, nil
		}
	}

	// 6. No token available.
	return nil, errors.New("no authentication token found; set GITHUB_TOKEN, sign in with `gh auth login`, or run `gh-secure --login --client-id <CLIENT_ID>`")
}

// Logout clears the cached token.
func Logout(logger applog.Logger) error {
	store, err := NewTokenStore()
	if err != nil {
		return err
	}
	return LogoutWithStore(logger, store)
}

// LogoutWithStore clears the cached token in store.
func LogoutWithStore(logger applog.Logger, store *TokenStore) error {
	if err := store.Clear(); err != nil {
		return err
	}
	logger.Info("Cached token removed from %s", store.Path())
	return nil
}

const (
	githubTokenSettingsURL = "https://github.com/settings/tokens"
	githubOAuthAppsURL     = "https://github.com/settings/applications"
)

// Revoke clears the local cached token and opens GitHub's token settings page.
func Revoke(logger applog.Logger) error {
	opts, err := defaultResolverOptions()
	if err != nil {
		return err
	}
	return RevokeWithOptions(logger, opts)
}

// RevokeWithOptions clears the local cache (failing closed if removal fails)
// and opens GitHub token settings using explicit options.
func RevokeWithOptions(logger applog.Logger, opts ResolverOptions) error {
	if opts.Store == nil {
		store, err := NewTokenStore()
		if err != nil {
			return err
		}
		opts.Store = store
	}
	if opts.PromptOut == nil {
		opts.PromptOut = os.Stderr
	}
	if opts.BrowserFn == nil {
		opts.BrowserFn = openBrowser
	}

	if err := opts.Store.Clear(); err != nil {
		return fmt.Errorf("clearing cached token: %w", err)
	}
	logger.Info("Local cached token cleared from %s", opts.Store.Path())

	_, _ = fmt.Fprintln(opts.PromptOut)
	_, _ = fmt.Fprintln(opts.PromptOut, "  To revoke your token on GitHub, visit one of:")
	_, _ = fmt.Fprintln(opts.PromptOut)
	_, _ = fmt.Fprintf(opts.PromptOut, "    PATs:        %s\n", githubTokenSettingsURL)
	_, _ = fmt.Fprintf(opts.PromptOut, "    OAuth Apps:  %s\n", githubOAuthAppsURL)
	_, _ = fmt.Fprintln(opts.PromptOut)
	_, _ = fmt.Fprintln(opts.PromptOut, "  Opening GitHub token settings in your browser...")
	_, _ = fmt.Fprintln(opts.PromptOut)

	if err := opts.BrowserFn(githubTokenSettingsURL); err != nil {
		logger.Warn("Could not open browser: %v", err)
		logger.Info("Please open the URL above manually.")
	}

	if os.Getenv("GITHUB_TOKEN") != "" {
		logger.Warn("GITHUB_TOKEN is still set in your environment. Run: unset GITHUB_TOKEN")
	}

	return nil
}

// openBrowser opens a strictly validated https://github.com URL without invoking
// cmd.exe on Windows and with GITHUB_TOKEN/GH_TOKEN stripped from child env.
func openBrowser(rawURL string) error {
	target, err := validateGitHubHTTPSURL(rawURL, false)
	if err != nil {
		return fmt.Errorf("refusing to open untrusted URL %q: %w", applog.SanitizeTerminal(rawURL), err)
	}

	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", target)
	case "linux":
		cmd = exec.Command("xdg-open", target)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	default:
		return fmt.Errorf("unsupported platform: %s", runtime.GOOS)
	}
	cmd.Env = scrubbedBrowserEnv(os.Environ())
	return cmd.Start()
}

func scrubbedBrowserEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if key, _, ok := strings.Cut(kv, "="); ok && isSensitiveGitHubEnvKey(key) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func isSensitiveGitHubEnvKey(key string) bool {
	return strings.EqualFold(key, "GITHUB_TOKEN") ||
		strings.EqualFold(key, "GH_TOKEN") ||
		strings.EqualFold(key, "GH_ENTERPRISE_TOKEN") ||
		strings.EqualFold(key, "GITHUB_ENTERPRISE_TOKEN")
}

func readGHCLIToken(ctx context.Context, rawUser string) (string, error) {
	cmdArgs := []string{"auth", "token"}
	if strings.TrimSpace(rawUser) != "" {
		validUser, err := ValidateGHUser(rawUser)
		if err != nil {
			return "", err
		}
		cmdArgs = append(cmdArgs, "--user", validUser)
	}

	ghPath, err := exec.LookPath("gh")
	if err != nil {
		return "", err
	}
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	out, err := exec.CommandContext(tctx, ghPath, cmdArgs...).Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func runDeviceFlow(ctx context.Context, logger applog.Logger, opts ResolverOptions, clientID string) (*TokenResponse, error) {
	dc, err := RequestDeviceCodeWithEndpoints(ctx, opts.Endpoints, clientID, DefaultScopes)
	if err != nil {
		return nil, err
	}

	_, _ = fmt.Fprintln(opts.PromptOut)
	_, _ = fmt.Fprintln(opts.PromptOut, "  ┌──────────────────────────────────────────────────┐")
	_, _ = fmt.Fprintf(opts.PromptOut, "  │  Open:  %-40s │\n", dc.VerificationURI)
	_, _ = fmt.Fprintf(opts.PromptOut, "  │  Code:  %-40s │\n", dc.UserCode)
	_, _ = fmt.Fprintln(opts.PromptOut, "  │                                                  │")
	_, _ = fmt.Fprintln(opts.PromptOut, "  │  Waiting for authorization...                    │")
	_, _ = fmt.Fprintln(opts.PromptOut, "  └──────────────────────────────────────────────────┘")
	_, _ = fmt.Fprintln(opts.PromptOut)

	token, err := PollForTokenWithEndpoints(ctx, opts.Endpoints, clientID, dc, opts.MinPollWait)
	if err != nil {
		return nil, err
	}

	logger.Info("Authorization successful")
	return token, nil
}
