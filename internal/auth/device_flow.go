package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	applog "github.com/frozen425/gh-secure-template-repo/internal/log"
)

const (
	defaultGitHubDeviceCodeURL = "https://github.com/login/device/code"
	defaultGitHubTokenURL      = "https://github.com/login/oauth/access_token"
	defaultHTTPTimeout         = 30 * time.Second
	maxOAuthResponseBytes      = 1 << 20 // 1 MiB ceiling on OAuth responses
	maxPollIntervalSeconds     = 300
	defaultDeviceCodeTTLSecs   = 900
	maxDeviceCodeTTLSecs       = 3600

	// DefaultScopes are the minimum OAuth scopes required for gh-secure.
	DefaultScopes = "repo,read:org"
)

// DeviceFlowEndpoints configures OAuth device flow endpoints and HTTP client.
type DeviceFlowEndpoints struct {
	DeviceCodeURL string
	TokenURL      string
	HTTPClient    *http.Client
	AllowInsecure bool // strictly for loopback (127.0.0.1 / ::1 / localhost) httptest servers
}

func noRedirectHTTPClient(base *http.Client) *http.Client {
	denyRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if base == nil {
		return &http.Client{
			Timeout:       defaultHTTPTimeout,
			CheckRedirect: denyRedirect,
		}
	}
	cloned := *base
	if cloned.Timeout <= 0 {
		cloned.Timeout = defaultHTTPTimeout
	}
	cloned.CheckRedirect = denyRedirect
	return &cloned
}

func defaultEndpoints() DeviceFlowEndpoints {
	return DeviceFlowEndpoints{
		DeviceCodeURL: defaultGitHubDeviceCodeURL,
		TokenURL:      defaultGitHubTokenURL,
		HTTPClient:    noRedirectHTTPClient(nil),
	}
}

func (e DeviceFlowEndpoints) withDefaults() DeviceFlowEndpoints {
	if e.DeviceCodeURL == "" {
		e.DeviceCodeURL = defaultGitHubDeviceCodeURL
	}
	if e.TokenURL == "" {
		e.TokenURL = defaultGitHubTokenURL
	}
	e.HTTPClient = noRedirectHTTPClient(e.HTTPClient)
	return e
}

// DeviceCodeResponse is returned by the initial device code request.
type DeviceCodeResponse struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

// TokenResponse is returned after successful authorization.
type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	Scope       string `json:"scope"`
}

// DeviceFlowError is returned when the token poll receives an OAuth error code.
type DeviceFlowError struct {
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *DeviceFlowError) Error() string {
	code := applog.SanitizeTerminal(e.Code)
	desc := applog.SanitizeTerminal(e.Description)
	if desc != "" {
		return fmt.Sprintf("%s: %s", code, desc)
	}
	return code
}

// RequestDeviceCode initiates the OAuth device flow against GitHub.
func RequestDeviceCode(ctx context.Context, clientID, scopes string) (*DeviceCodeResponse, error) {
	return RequestDeviceCodeWithEndpoints(ctx, defaultEndpoints(), clientID, scopes)
}

// RequestDeviceCodeWithEndpoints initiates the OAuth device flow using explicit endpoints.
func RequestDeviceCodeWithEndpoints(ctx context.Context, cfg DeviceFlowEndpoints, clientID, scopes string) (*DeviceCodeResponse, error) {
	cfg = cfg.withDefaults()

	data := url.Values{
		"client_id": {clientID},
		"scope":     {scopes},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.DeviceCodeURL, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("device code request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("device code request returned HTTP %d", resp.StatusCode)
	}

	body, err := readBoundedOAuthBody(resp.Body, maxOAuthResponseBytes)
	if err != nil {
		return nil, err
	}

	var dcr DeviceCodeResponse
	if err := json.Unmarshal(body, &dcr); err != nil {
		return nil, fmt.Errorf("parsing device code response: %w", err)
	}

	if dcr.DeviceCode == "" {
		var errResp DeviceFlowError
		if json.Unmarshal(body, &errResp) == nil && errResp.Code != "" {
			return nil, &errResp
		}
		return nil, errors.New("empty device code in OAuth response")
	}

	dcr.UserCode = applog.SanitizeTerminal(dcr.UserCode)
	cleanURI, err := validateGitHubHTTPSURL(dcr.VerificationURI, cfg.AllowInsecure)
	if err != nil {
		return nil, fmt.Errorf("invalid verification_uri: %w", err)
	}
	dcr.VerificationURI = cleanURI

	return &dcr, nil
}

// PollForToken polls GitHub until authorization succeeds, fails, or ctx is cancelled.
func PollForToken(ctx context.Context, clientID string, dc *DeviceCodeResponse) (*TokenResponse, error) {
	return PollForTokenWithEndpoints(ctx, defaultEndpoints(), clientID, dc, 5*time.Second)
}

// PollForTokenWithEndpoints polls explicit endpoints with a configurable minimum poll floor.
func PollForTokenWithEndpoints(ctx context.Context, cfg DeviceFlowEndpoints, clientID string, dc *DeviceCodeResponse, minInterval time.Duration) (*TokenResponse, error) {
	if dc == nil || dc.DeviceCode == "" {
		return nil, errors.New("invalid or empty device code response")
	}
	cfg = cfg.withDefaults()
	if minInterval <= 0 {
		minInterval = 5 * time.Second
	}

	slowDownStep := min(minInterval, 5*time.Second)

	intervalSecs := min(max(dc.Interval, 0), maxPollIntervalSeconds)
	interval := max(time.Duration(intervalSecs)*time.Second, minInterval)

	expiresIn := dc.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = defaultDeviceCodeTTLSecs
	} else if expiresIn > maxDeviceCodeTTLSecs {
		expiresIn = maxDeviceCodeTTLSecs
	}
	deadline := time.Now().Add(time.Duration(expiresIn) * time.Second)

	timer := time.NewTimer(interval)
	defer timer.Stop()

	for {
		if time.Now().After(deadline) {
			return nil, errors.New("device flow authorization timed out (code expired)")
		}

		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("device flow cancelled: %w", ctx.Err())
		case <-timer.C:
		}

		token, err := exchangeDeviceCode(ctx, cfg, clientID, dc.DeviceCode)
		if err != nil {
			var dfe *DeviceFlowError
			if errors.As(err, &dfe) {
				switch dfe.Code {
				case "authorization_pending":
					timer.Reset(interval)
					continue
				case "slow_down":
					interval = min(interval+slowDownStep, time.Duration(maxPollIntervalSeconds)*time.Second)
					timer.Reset(interval)
					continue
				case "expired_token":
					return nil, errors.New("device code expired; please restart the login flow")
				case "access_denied":
					return nil, errors.New("authorization was denied by the user")
				default:
					return nil, err
				}
			}
			return nil, err
		}
		return token, nil
	}
}

func exchangeDeviceCode(ctx context.Context, cfg DeviceFlowEndpoints, clientID, deviceCode string) (*TokenResponse, error) {
	data := url.Values{
		"client_id":   {clientID},
		"device_code": {deviceCode},
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.TokenURL, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token exchange request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token exchange returned HTTP %d", resp.StatusCode)
	}

	body, err := readBoundedOAuthBody(resp.Body, maxOAuthResponseBytes)
	if err != nil {
		return nil, err
	}

	var errResp DeviceFlowError
	if json.Unmarshal(body, &errResp) == nil && errResp.Code != "" {
		return nil, &errResp
	}

	var token TokenResponse
	if err := json.Unmarshal(body, &token); err != nil {
		return nil, fmt.Errorf("parsing token response: %w", err)
	}

	if token.AccessToken == "" {
		return nil, fmt.Errorf("no access token in OAuth response (HTTP %d)", resp.StatusCode)
	}

	return &token, nil
}

func readBoundedOAuthBody(r io.Reader, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("reading OAuth response: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("OAuth response exceeds %d-byte limit", limit)
	}
	return body, nil
}

// validateGitHubHTTPSURL verifies raw is printable ASCII without whitespace,
// opaque parts, or embedded userinfo, and targets https://github.com (with no
// custom port) — or an explicit loopback address when allowLoopbackHTTP is true.
func validateGitHubHTTPSURL(raw string, allowLoopbackHTTP bool) (string, error) {
	if raw == "" {
		return "", errors.New("empty URL")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] >= 0x7f {
			return "", errors.New("URL contains whitespace, control, or non-ASCII characters")
		}
	}

	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.Opaque != "" || parsed.User != nil {
		return "", errors.New("invalid URL authority or userinfo")
	}

	host := strings.ToLower(parsed.Hostname())
	if allowLoopbackHTTP && (parsed.Scheme == "http" || parsed.Scheme == "https") && isLoopbackHost(host) {
		return parsed.String(), nil
	}

	if parsed.Scheme != "https" || host != "github.com" || parsed.Port() != "" {
		return "", fmt.Errorf("untrusted URL host %q (expected https://github.com)", applog.SanitizeTerminal(parsed.Host))
	}
	return parsed.String(), nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}
