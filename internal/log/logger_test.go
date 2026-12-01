package log

import (
	"bytes"
	"math"
	"strings"
	"testing"
	"time"
)

func TestStdLogger_NormalJSONAndDLPRedaction(t *testing.T) {
	var outBuf, errBuf bytes.Buffer
	l := NewLoggerWithWriters(false, &outBuf, &errBuf)

	l.Debug("hidden %d", 1)
	l.Info("Token cached to /Users/dev/.config/gh-secure/token.json")
	l.Warn("leaked pat ghp_1234567890abcdefABCDEF and github_pat_11AA22BB_secret99")
	l.Error("auth Bearer superSecretTokenValue123 and https://admin:hunter2@github.com/org/repo\n[INFO] forged line \x1b[31mRED\x1b[0m \u202eBIDI")

	if strings.Contains(outBuf.String(), "hidden") {
		t.Error("debug output should be suppressed when debug=false")
	}
	// Prose starting with "Token " and file path "token.json" MUST NOT be falsely redacted!
	if !strings.Contains(outBuf.String(), "[INFO] Token cached to /Users/dev/.config/gh-secure/token.json") {
		t.Errorf("prose status line was mangled: %q", outBuf.String())
	}

	errStr := errBuf.String()
	for _, forbidden := range []string{
		"1234567890abcdefABCDEF",
		"11AA22BB_secret99",
		"superSecretTokenValue123",
		"hunter2",
		"\x1b",
		"\u202e",
		"\n[INFO] forged line",
	} {
		if strings.Contains(errStr, forbidden) {
			t.Errorf("forbidden secret/injection substring %q leaked into log output:\n%s", forbidden, errStr)
		}
	}
	for _, expected := range []string{
		"ghp_[REDACTED]",
		"github_pat_[REDACTED]",
		"Bearer [REDACTED]",
		"://[REDACTED]@github.com/org/repo",
		"RED BIDI",
	} {
		if !strings.Contains(errStr, expected) {
			t.Errorf("expected redacted marker %q in stderr:\n%s", expected, errStr)
		}
	}

	var dbgOut, dbgErr bytes.Buffer
	dl := NewLoggerWithWriters(true, &dbgOut, &dbgErr)
	dl.Debug("oauth gho_tok987654")
	if strings.Contains(dbgOut.String(), "tok987654") || !strings.Contains(dbgOut.String(), "gho_[REDACTED]") {
		t.Errorf("expected debug DLP redaction, got %q", dbgOut.String())
	}

	_ = NewLogger(false)
	_ = NewLogger(true, true)
}

func TestScrubLogMessage_AdversarialSplitReassemblySchemeAndAuthHeaderVariants(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		forbidden string
		want      string
	}{
		{
			name:      "ansi_csi_adjacent_to_github_token",
			input:     "\x1b[31mghp_AnsiAdjacentSecret999\x1b[0m",
			forbidden: "AnsiAdjacentSecret999",
			want:      "ghp_[REDACTED]",
		},
		{
			name:      "ansi_csi_adjacent_to_bearer",
			input:     "\x1b[31mBearer AnsiBearerSecret999\x1b[0m",
			forbidden: "AnsiBearerSecret999",
			want:      "Bearer [REDACTED]",
		},
		{
			name:      "zero_width_split_github_token",
			input:     "gh\u200bp_\u200bZeroWidthSplitSecret999",
			forbidden: "ZeroWidthSplitSecret999",
			want:      "ghp_[REDACTED]",
		},
		{
			name:      "zero_width_split_userinfo_url",
			input:     "https:\u200b//admin:ZeroWidthPass999@github.com/org/repo",
			forbidden: "ZeroWidthPass999",
			want:      "https://[REDACTED]@github.com/org/repo",
		},
		{
			name:      "bearer_with_tab_separator",
			input:     "Authorization: Bearer\tTabSeparatedSecret999",
			forbidden: "TabSeparatedSecret999",
			want:      "Bearer [REDACTED]",
		},
		{
			name:      "scheme_without_at_containing_github_token_reg01",
			input:     "token://github_pat_11AA22BB_SchemeHostSecret99 and https://ghp_SubdomainSecret99.example.com/repo",
			forbidden: "SchemeHostSecret99",
			want:      "token://github_pat_[REDACTED] and https://ghp_[REDACTED].example.com/repo",
		},
		{
			name:      "authorization_token_header_legacy_hex",
			input:     "Authorization: token 0123456789abcdef0123456789abcdef01234567",
			forbidden: "0123456789abcdef0123456789abcdef01234567",
			want:      "Authorization: token [REDACTED]",
		},
		{
			name:      "oauth_query_and_json_secret_fields",
			input:     `https://example.com/cb?access_token=QuerySecret123&token=UrlTok456 {"access_token":"JsonSecret789","client_secret":"CliSec000"}`,
			forbidden: "JsonSecret789",
			want:      `https://example.com/cb?access_token=[REDACTED]&token=[REDACTED] {"access_token":"[REDACTED]","client_secret":"[REDACTED]"}`,
		},
		{
			name:      "json_escaped_quote_after_bearer_secret",
			input:     `{"hdr":"Bearer EscapedQuoteSecret999\"}`,
			forbidden: "EscapedQuoteSecret999",
			want:      `{"hdr":"Bearer [REDACTED]\"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ScrubLogMessage(tc.input)
			if strings.Contains(got, tc.forbidden) {
				t.Fatalf("secret %q leaked in %q", tc.forbidden, got)
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("got %q, want substring %q", got, tc.want)
			}
		})
	}
}

func TestScrubLogMessage_StraddlingTruncationBoundaryRedactsFirst(t *testing.T) {
	// Place a live token right across the 16 KiB MaxLogMessageBytes boundary so
	// naive truncate-before-scrub would leak the prefix half of the secret.
	prefix := strings.Repeat("a", MaxLogMessageBytes-8)
	secret := "ghp_BoundaryCrossingSecretToken99999"
	got := ScrubLogMessage(prefix + " " + secret + " trailing")
	if strings.Contains(got, "Boundary") {
		t.Fatalf("secret crossing MaxLogMessageBytes leaked unredacted: %q", got[len(got)-40:])
	}
	if !strings.HasSuffix(got, "...[truncated]") {
		t.Fatalf("expected ...[truncated] suffix, got %q", got[len(got)-30:])
	}
}

// requireLinearCostRatio verifies linear O(N) scaling without brittle fixed
// wall-clock thresholds by comparing fastest-of-K samples of T(large) vs T(small).
func requireLinearCostRatio(t *testing.T, smallN, largeN int, maxFactor float64, build func(int) string, fn func(string) string) {
	t.Helper()
	smallIn := build(smallN)
	largeIn := build(largeN)

	// Warm up CPU caches / allocator.
	_ = fn(smallIn)
	_ = fn(largeIn)

	const samples = 7
	const smallBatch = 32
	minSmall := time.Duration(math.MaxInt64)
	for range samples {
		start := time.Now()
		for range smallBatch {
			_ = fn(smallIn)
		}
		if d := time.Since(start) / smallBatch; d < minSmall {
			minSmall = d
		}
	}
	if minSmall <= 0 {
		minSmall = time.Nanosecond
	}

	minLarge := time.Duration(math.MaxInt64)
	for range samples {
		start := time.Now()
		_ = fn(largeIn)
		if d := time.Since(start); d < minLarge {
			minLarge = d
		}
	}

	sizeRatio := float64(largeN) / float64(smallN)
	observedRatio := float64(minLarge) / float64(minSmall)
	if observedRatio > sizeRatio*maxFactor {
		t.Fatalf("super-linear scaling detected: N=%d->%d (%.1fx), time=%s->%s (%.1fx > %.1fx ceiling)",
			smallN, largeN, sizeRatio, minSmall, minLarge, observedRatio, sizeRatio*maxFactor)
	}
}

func TestScrubSecretsAndSanitize_LinearCostRatio(t *testing.T) {
	buildAdversarial := func(targetBytes int) string {
		// Mix repeated "://" without '@', partial prefixes, Authorization headers,
		// query params, ANSI escapes, and Bidi controls to defeat quadratic rescans.
		chunk := "https://no-auth-host.example.com:8443/path/sub://nested Authorization: token short ?access_token=abc12345 Bearer short ghp_1234567890abcdef \x1b[31m\u202e "
		reps := (targetBytes / len(chunk)) + 1
		return strings.Repeat(chunk, reps)[:targetBytes]
	}

	// 4 KiB vs 256 KiB (64x input growth; quadratic O(N^2) would be ~4,096x).
	requireLinearCostRatio(t, 4<<10, 256<<10, 6.0, buildAdversarial, ScrubLogMessage)
}
