package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type stubLogger struct{}

func (s *stubLogger) Debug(string, ...any) {}
func (s *stubLogger) Info(string, ...any)  {}
func (s *stubLogger) Warn(string, ...any)  {}
func (s *stubLogger) Error(string, ...any) {}

func TestTokenStore_ConfinedSaveLoadClearPermissionsAndSymlinkDefense(t *testing.T) {
	// t.TempDir() starts at 0755 on Unix; Save must tighten s.dir to 0700!
	dir := filepath.Join(t.TempDir(), "gh-secure")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	store := NewTokenStoreWithDir(dir)

	if err := store.Save(nil); err == nil {
		t.Fatal("expected error saving nil token")
	}

	tok, err := store.Load()
	if err != nil || tok != nil {
		t.Fatalf("Load on empty dir = %v, %v; want nil, nil", tok, err)
	}

	if err := store.Save(&TokenResponse{
		AccessToken: "gho_test_token_123",
		TokenType:   "bearer",
		Scope:       "repo,read:org",
	}); err != nil {
		t.Fatalf("Save error: %v", err)
	}

	if runtime.GOOS != "windows" {
		dirInfo, dErr := os.Lstat(dir)
		if dErr != nil {
			t.Fatal(dErr)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0700 {
			t.Errorf("config dir mode = %o, want 0700", perm)
		}
		st, fErr := os.Lstat(store.Path())
		if fErr != nil {
			t.Fatal(fErr)
		}
		if perm := st.Mode().Perm(); perm != 0600 {
			t.Errorf("token.json mode = %o, want 0600", perm)
		}
	}

	loaded, err := store.Load()
	if err != nil || loaded == nil || loaded.AccessToken != "gho_test_token_123" {
		t.Fatalf("Load = %+v, %v", loaded, err)
	}

	if err := store.Clear(); err != nil {
		t.Fatalf("Clear error: %v", err)
	}
	if err := store.Clear(); err != nil {
		t.Fatalf("idempotent Clear error: %v", err)
	}

	// Negative 1: Oversized (> 64 KiB) token.json fails closed without unbounded read.
	oversized := bytes.Repeat([]byte("a"), maxTokenFileBytes+128)
	if err := os.WriteFile(store.Path(), oversized, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("expected oversized token.json to be rejected")
	}
	_ = os.Remove(store.Path())

	// Negative 2: Symlinked token.json leaf rejected across Save, Load, and Clear.
	victim := filepath.Join(t.TempDir(), "victim.txt")
	_ = os.WriteFile(victim, []byte(`{"access_token":"stolen"}`), 0600)
	if sErr := os.Symlink(victim, store.Path()); sErr == nil {
		if _, err := store.Load(); err == nil {
			t.Error("expected symlinked token.json Load to fail")
		}
		if err := store.Save(&TokenResponse{AccessToken: "gho_new"}); err == nil {
			t.Error("expected symlinked token.json Save to fail")
		}
		if err := store.Clear(); err == nil {
			t.Error("expected symlinked token.json Clear to fail")
		}
		_ = os.Remove(store.Path())
	}

	// Negative 3: Symlinked s.dir rejected across Save, Load, and Clear.
	targetDir := t.TempDir()
	symlinkDir := filepath.Join(t.TempDir(), "gh-secure-link")
	if sErr := os.Symlink(targetDir, symlinkDir); sErr == nil {
		symStore := NewTokenStoreWithDir(symlinkDir)
		if err := symStore.Save(&TokenResponse{AccessToken: "gho_x"}); err == nil {
			t.Error("expected symlinked config dir Save to fail")
		}
		if _, err := symStore.Load(); err == nil {
			t.Error("expected symlinked config dir Load to fail")
		}
		if err := symStore.Clear(); err == nil {
			t.Error("expected symlinked config dir Clear to fail")
		}
	}
}

func TestDeviceFlow_SuccessAfterPendingSanitizesCSIAndBidi(t *testing.T) {
	var polls atomic.Int32
	var srvURL string

	mux := http.NewServeMux()
	mux.HandleFunc("/login/device/code", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(DeviceCodeResponse{
			DeviceCode:      "dev-123",
			UserCode:        "ABCD-1234\x1b[31m\u202e", // ANSI CSI + Unicode Bidi RLO!
			VerificationURI: srvURL + "/login/device",
			ExpiresIn:       60,
			Interval:        0,
		})
	})
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, _ *http.Request) {
		switch polls.Add(1) {
		case 1:
			_ = json.NewEncoder(w).Encode(DeviceFlowError{Code: "authorization_pending", Description: "waiting"})
		default:
			_ = json.NewEncoder(w).Encode(TokenResponse{AccessToken: "gho_live_tok", TokenType: "bearer", Scope: "repo"})
		}
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	store := NewTokenStoreWithDir(filepath.Join(t.TempDir(), "gh-secure"))
	var promptBuf bytes.Buffer
	opts := ResolverOptions{
		Store:       store,
		PromptOut:   &promptBuf,
		MinPollWait: 2 * time.Millisecond,
		Endpoints: DeviceFlowEndpoints{
			DeviceCodeURL: srv.URL + "/login/device/code",
			TokenURL:      srv.URL + "/login/oauth/access_token",
			HTTPClient:    srv.Client(),
			AllowInsecure: true,
		},
	}

	res, err := ResolveTokenWithOptions(context.Background(), &stubLogger{}, "Iv1.client", true, opts)
	if err != nil {
		t.Fatalf("ResolveTokenWithOptions(--login) failed: %v", err)
	}
	if res.Token != "gho_live_tok" || res.Source != SourceDeviceFlow {
		t.Errorf("unexpected result: %+v", res)
	}
	if strings.Contains(promptBuf.String(), "\x1b") || strings.Contains(promptBuf.String(), "\u202e") {
		t.Errorf("ANSI CSI or Unicode Bidi sequence leaked into prompt output: %q", promptBuf.String())
	}
}

func TestDeviceFlow_SecurityGuards_URIAuthorityRedirectsOversizeAndCancel(t *testing.T) {
	// 1. URI validator rejects userinfo, custom port, non-loopback AllowInsecure, whitespace, and non-ASCII.
	badURIs := []struct {
		uri           string
		allowLoopback bool
	}{
		{"", false},
		{"http://github.com/login/device", false},
		{"https://evil@github.com/login/device", false},
		{"https://github.com:8443/login/device", false},
		{"https://evil.example.com/phish", false},
		{"http://evil.example.com/phish", true}, // AllowInsecure MUST still reject non-loopback!
		{"https://github.com/login/device\u202e", false},
		{"https://github.com/login/device with space", false},
	}
	for _, tc := range badURIs {
		if _, err := validateGitHubHTTPSURL(tc.uri, tc.allowLoopback); err == nil {
			t.Errorf("validateGitHubHTTPSURL(%q, allowLoopback=%v) unexpectedly succeeded", tc.uri, tc.allowLoopback)
		}
	}
	if got, err := validateGitHubHTTPSURL("https://github.com/login/device", false); err != nil || got != "https://github.com/login/device" {
		t.Errorf("valid GitHub HTTPS URL failed: %q, %v", got, err)
	}

	// 2. HTTP 307/302 redirects on OAuth endpoints are blocked (never followed).
	redirectHit := false
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectHit = true
		_ = json.NewEncoder(w).Encode(DeviceCodeResponse{
			DeviceCode:      "forged",
			UserCode:        "FORG",
			VerificationURI: "https://github.com/login/device",
		})
	}))
	defer targetSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL, http.StatusTemporaryRedirect) // 307!
	}))
	defer redirSrv.Close()

	if _, err := RequestDeviceCodeWithEndpoints(context.Background(), DeviceFlowEndpoints{
		DeviceCodeURL: redirSrv.URL,
		HTTPClient:    redirSrv.Client(),
	}, "cid", DefaultScopes); err == nil || redirectHit {
		t.Fatalf("expected 307 redirect to fail closed without following; err=%v, redirectHit=%v", err, redirectHit)
	}

	// 3. Oversized (> 1 MiB) OAuth response fails closed instead of silent truncation.
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte(" "), maxOAuthResponseBytes+64))
	}))
	defer bigSrv.Close()

	if _, err := RequestDeviceCodeWithEndpoints(context.Background(), DeviceFlowEndpoints{
		DeviceCodeURL: bigSrv.URL,
		HTTPClient:    bigSrv.Client(),
	}, "cid", DefaultScopes); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversize error, got %v", err)
	}

	// 4. Context cancellation & nil dc check.
	if _, err := PollForToken(context.Background(), "cid", nil); err == nil {
		t.Error("expected nil DeviceCodeResponse error")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := PollForTokenWithEndpoints(ctx, defaultEndpoints(), "cid", &DeviceCodeResponse{
		DeviceCode: "dev",
		ExpiresIn:  999999999, // clamped safely without int64 overflow
		Interval:   999999999,
	}, 20*time.Millisecond); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestResolveToken_PrecedenceFailClosedStoreAndGHUserValidation(t *testing.T) {
	store := NewTokenStoreWithDir(filepath.Join(t.TempDir(), "gh-secure"))
	if err := store.Save(&TokenResponse{AccessToken: "cached_tok"}); err != nil {
		t.Fatal(err)
	}

	// 1. GITHUB_TOKEN env takes precedence over cached token.
	t.Setenv("GITHUB_TOKEN", "env_tok")
	res, err := ResolveTokenWithOptions(context.Background(), &stubLogger{}, "", false, ResolverOptions{Store: store})
	if err != nil || res.Token != "env_tok" || res.Source != SourceEnvVar {
		t.Fatalf("expected env_tok, got %+v, %v", res, err)
	}

	// 2. Cached token used when GITHUB_TOKEN is empty.
	t.Setenv("GITHUB_TOKEN", "")
	res, err = ResolveTokenWithOptions(context.Background(), &stubLogger{}, "", false, ResolverOptions{Store: store})
	if err != nil || res.Token != "cached_tok" || res.Source != SourceCached {
		t.Fatalf("expected cached_tok, got %+v, %v", res, err)
	}

	// 3. Revoke clears even corrupt token.json and fails closed if store dir is a symlink.
	_ = os.WriteFile(store.Path(), []byte("{corrupt-json"), 0600)
	var openedURL string
	var promptBuf bytes.Buffer
	if err := RevokeWithOptions(&stubLogger{}, ResolverOptions{
		Store:     store,
		PromptOut: &promptBuf,
		BrowserFn: func(u string) error {
			openedURL = u
			return nil
		},
	}); err != nil {
		t.Fatalf("RevokeWithOptions error: %v", err)
	}
	if openedURL != githubTokenSettingsURL {
		t.Errorf("openedURL = %q, want %q", openedURL, githubTokenSettingsURL)
	}
	if _, statErr := os.Lstat(store.Path()); !errors.Is(statErr, os.ErrNotExist) {
		t.Error("expected corrupt token.json to be deleted by RevokeWithOptions")
	}

	// 4. --gh-user validation rejects " -h" (trim-order bypass), slashes, spaces, and handles ("", nil) cleanly.
	for _, badUser := range []string{"-h", " -h", "alice/bob", "alice bob", "alice\x1b"} {
		if _, err := ValidateGHUser(badUser); err == nil {
			t.Errorf("ValidateGHUser(%q) unexpectedly succeeded", badUser)
		}
		if _, err := readGHCLIToken(context.Background(), badUser); err == nil {
			t.Errorf("readGHCLIToken(%q) unexpectedly succeeded", badUser)
		}
	}
	_, err = ResolveTokenWithOptions(context.Background(), &stubLogger{}, "", false, ResolverOptions{
		Store:     store,
		GHUser:    "gomez_jgsw",
		GHTokenFn: func(context.Context, string) (string, error) { return "", nil },
	})
	if err == nil || strings.Contains(err.Error(), "%!w") {
		t.Fatalf("expected clean empty-token error without %%!w(<nil>), got %v", err)
	}

	// 5. scrubbedBrowserEnv strips GITHUB_TOKEN / GH_TOKEN / enterprise variants case-insensitively (Windows env safety).
	scrubbed := scrubbedBrowserEnv([]string{
		"PATH=/usr/bin",
		"GITHUB_TOKEN=secret1",
		"github_token=secret2",
		"GitHub_Token=secret3",
		"GH_TOKEN=secret4",
		"gh_token=secret5",
		"GH_ENTERPRISE_TOKEN=secret6",
		"github_enterprise_token=secret7",
		"HOME=/tmp",
	})
	for _, kv := range scrubbed {
		if strings.Contains(kv, "secret") {
			t.Errorf("token leaked into browser env: %s", kv)
		}
	}
	if len(scrubbed) != 2 {
		t.Errorf("expected 2 non-sensitive env vars preserved, got %v", scrubbed)
	}

	// 6. openBrowser rejects userinfo, custom ports, and non-github URLs.
	for _, badBrowserURL := range []string{"http://evil.example.com", "https://evil@github.com/settings", "https://github.com:8443/settings"} {
		if err := openBrowser(badBrowserURL); err == nil {
			t.Errorf("expected openBrowser(%q) to fail", badBrowserURL)
		}
	}

	// 7. Terminal OAuth error codes & isolated top-level wrappers.
	tmpCfg := t.TempDir()
	t.Setenv("HOME", tmpCfg)
	t.Setenv("XDG_CONFIG_HOME", tmpCfg)
	t.Setenv("AppData", tmpCfg)
	t.Setenv("GITHUB_TOKEN", "from_env")
	if _, err := ResolveToken(context.Background(), &stubLogger{}, "", false); err != nil {
		t.Fatalf("ResolveToken: %v", err)
	}
	if err := Logout(&stubLogger{}); err != nil {
		t.Fatalf("Logout: %v", err)
	}

	for _, terminalCode := range []string{"expired_token", "access_denied", "unsupported_grant_type"} {
		var step atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if step.Add(1) == 1 {
				_ = json.NewEncoder(w).Encode(DeviceFlowError{Code: "slow_down"})
				return
			}
			_ = json.NewEncoder(w).Encode(DeviceFlowError{Code: terminalCode, Description: "stopped"})
		}))
		_, pErr := PollForTokenWithEndpoints(context.Background(), DeviceFlowEndpoints{
			TokenURL:   srv.URL,
			HTTPClient: srv.Client(),
		}, "cid", &DeviceCodeResponse{DeviceCode: "d", ExpiresIn: 30, Interval: 0}, time.Millisecond)
		srv.Close()
		if pErr == nil {
			t.Errorf("expected error for terminal code %s", terminalCode)
		}
	}
}

func TestResolveToken_FailClosedStoreErrorsGHFallbackAndLoopback(t *testing.T) {
	// 1. --login MUST fail closed when Store.Save fails (e.g. symlinked config dir).
	realDir := t.TempDir()
	symDir := filepath.Join(t.TempDir(), "sym-gh-secure")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	symStore := NewTokenStoreWithDir(symDir)

	var srvURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/code", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(DeviceCodeResponse{
			DeviceCode:      "dev-x",
			UserCode:        "CODE-1",
			VerificationURI: srvURL + "/verify",
			ExpiresIn:       30,
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(TokenResponse{AccessToken: "gho_valid", TokenType: "bearer"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	var promptBuf bytes.Buffer
	_, loginErr := ResolveTokenWithOptions(context.Background(), &stubLogger{}, "Iv1.abc", true, ResolverOptions{
		Store:       symStore,
		PromptOut:   &promptBuf,
		MinPollWait: time.Millisecond,
		Endpoints: DeviceFlowEndpoints{
			DeviceCodeURL: srv.URL + "/code",
			TokenURL:      srv.URL + "/token",
			HTTPClient:    srv.Client(),
			AllowInsecure: true,
		},
	})
	if loginErr == nil {
		t.Fatal("expected --login to fail closed when Store.Save fails on symlinked dir")
	}

	// 2. --revoke MUST fail closed when Store.Clear fails on symlinked dir.
	if revErr := RevokeWithOptions(&stubLogger{}, ResolverOptions{
		Store:     symStore,
		PromptOut: &promptBuf,
		BrowserFn: func(string) error { return nil },
	}); revErr == nil {
		t.Fatal("expected RevokeWithOptions to fail closed when Store.Clear fails")
	}

	// 3. Explicit --gh-user success + automatic gh CLI fallback + exhausted precedence error.
	cleanStore := NewTokenStoreWithDir(filepath.Join(t.TempDir(), "clean"))
	t.Setenv("GITHUB_TOKEN", "")

	resUser, err := ResolveTokenWithOptions(context.Background(), &stubLogger{}, "", false, ResolverOptions{
		Store:     cleanStore,
		GHUser:    "gomez_jgsw",
		GHTokenFn: func(_ context.Context, user string) (string, error) { return "gho_for_" + user + "\n", nil },
	})
	if err != nil || resUser.Token != "gho_for_gomez_jgsw" {
		t.Fatalf("unexpected --gh-user result: %+v, %v", resUser, err)
	}

	resFallback, err := ResolveTokenWithOptions(context.Background(), &stubLogger{}, "", false, ResolverOptions{
		Store:     cleanStore,
		GHTokenFn: func(context.Context, string) (string, error) { return "gho_cli_default\n", nil },
	})
	if err != nil || resFallback.Token != "gho_cli_default" || resFallback.Source != SourceGHCLI {
		t.Fatalf("unexpected gh fallback result: %+v, %v", resFallback, err)
	}

	if _, err := ResolveTokenWithOptions(context.Background(), &stubLogger{}, "", false, ResolverOptions{
		Store:     cleanStore,
		GHTokenFn: func(context.Context, string) (string, error) { return "", errors.New("gh not logged in") },
	}); err == nil {
		t.Fatal("expected error when no token source is available")
	}

	// 4. DeviceFlowError.Error(), loopback IPv6/localhost URI checks, and fake gh binary on PATH.
	if (&DeviceFlowError{Code: "slow_down", Description: "wait 5s"}).Error() != "slow_down: wait 5s" {
		t.Error("unexpected DeviceFlowError.Error() with description")
	}
	if (&DeviceFlowError{Code: "slow_down"}).Error() != "slow_down" {
		t.Error("unexpected DeviceFlowError.Error() without description")
	}
	for _, loopURI := range []string{"http://localhost:8080/login", "http://[::1]:9000/login"} {
		if _, err := validateGitHubHTTPSURL(loopURI, true); err != nil {
			t.Errorf("expected loopback URI %q allowed in test mode: %v", loopURI, err)
		}
	}

	if runtime.GOOS != "windows" {
		binDir := t.TempDir()
		fakeGH := filepath.Join(binDir, "gh")
		script := "#!/bin/sh\necho \"gho_from_fake_gh_binary\"\n"
		if err := os.WriteFile(fakeGH, []byte(script), 0700); err == nil {
			t.Setenv("PATH", binDir)
			tok, gErr := readGHCLIToken(context.Background(), "octocat")
			if gErr != nil || strings.TrimSpace(tok) != "gho_from_fake_gh_binary" {
				t.Errorf("readGHCLIToken with fake gh = %q, %v", tok, gErr)
			}
		}
	}
}
