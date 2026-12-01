package log

import (
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxSanitizeInputBytes bounds untrusted input length before scanning (1 MiB).
	MaxSanitizeInputBytes = 1 << 20
	// MaxLogMessageBytes bounds emitted single-line log length after secret scrubbing (16 KiB).
	MaxLogMessageBytes = 16 << 10
)

// Logger defines the logging interface used throughout the application.
type Logger interface {
	Debug(format string, args ...any)
	Info(format string, args ...any)
	Warn(format string, args ...any)
	Error(format string, args ...any)
}

// StdLogger implements Logger using the standard library log package.
// Normally: Info/Debug -> STDOUT, Warn/Error -> STDERR.
// In JSON mode: ALL output -> STDERR so STDOUT is reserved strictly for JSON data.
type StdLogger struct {
	debug  bool
	stdout *log.Logger
	stderr *log.Logger
}

// NewLogger creates a new StdLogger with optional debug and JSON mode routing.
func NewLogger(debug bool, jsonMode ...bool) *StdLogger {
	out := io.Writer(os.Stdout)
	if len(jsonMode) > 0 && jsonMode[0] {
		out = os.Stderr
	}
	return NewLoggerWithWriters(debug, out, os.Stderr)
}

// NewLoggerWithWriters creates a StdLogger writing to explicit writers (useful for tests).
func NewLoggerWithWriters(debug bool, infoOut, errOut io.Writer) *StdLogger {
	return &StdLogger{
		debug:  debug,
		stdout: log.New(infoOut, "", log.LstdFlags),
		stderr: log.New(errOut, "", log.LstdFlags),
	}
}

func (l *StdLogger) Debug(format string, args ...any) {
	if l.debug {
		_ = l.stdout.Output(2, "[DEBUG] "+ScrubLogMessage(fmt.Sprintf(format, args...)))
	}
}

func (l *StdLogger) Info(format string, args ...any) {
	_ = l.stdout.Output(2, "[INFO] "+ScrubLogMessage(fmt.Sprintf(format, args...)))
}

func (l *StdLogger) Warn(format string, args ...any) {
	_ = l.stderr.Output(2, "[WARN] "+ScrubLogMessage(fmt.Sprintf(format, args...)))
}

func (l *StdLogger) Error(format string, args ...any) {
	_ = l.stderr.Output(2, "[ERROR] "+ScrubLogMessage(fmt.Sprintf(format, args...)))
}

// SanitizeTerminal strips ANSI CSI escape sequences, newlines/tabs (converted to
// single spaces), ASCII control codes, and non-printable Unicode runes (including
// Cf Bidi overrides U+202E / U+2066..U+2069, zero-width format chars U+200B, and
// line separators U+2028/U+2029) in a single linear O(N) forward pass.
func SanitizeTerminal(s string) string {
	s = truncateUTF8(s, MaxSanitizeInputBytes)
	if s == "" {
		return ""
	}

	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			// Skip ANSI CSI sequence: ESC '[' <params 0x30..0x3F>* <intermediates 0x20..0x2F>* <final 0x40..0x7E>
			if i+1 < len(s) && s[i+1] == '[' {
				j := i + 2
				for j < len(s) && s[j] >= 0x30 && s[j] <= 0x3f {
					j++
				}
				for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
					j++
				}
				if j < len(s) && s[j] >= 0x40 && s[j] <= 0x7e {
					j++
				}
				i = j
				continue
			}
			i++
			continue
		}

		if s[i] == '\r' || s[i] == '\n' || s[i] == '\t' {
			b.WriteByte(' ')
			i++
			continue
		}

		if s[i] < utf8.RuneSelf {
			if s[i] >= 0x20 && s[i] < 0x7f {
				b.WriteByte(s[i])
			}
			i++
			continue
		}

		r, width := utf8.DecodeRuneInString(s[i:])
		if r != utf8.RuneError && unicode.IsPrint(r) {
			b.WriteRune(r)
		}
		i += width
	}

	return b.String()
}

// ScrubLogMessage first strips ANSI escapes, zero-width/Bidi format characters,
// and control/newline characters via SanitizeTerminal (preventing split-token
// reassembly bypasses), then redacts GitHub tokens, Authorization Bearer/token
// headers, OAuth/query secret parameters, and URL userinfo credentials across the
// full 1 MiB window before enforcing the 16 KiB MaxLogMessageBytes ceiling.
func ScrubLogMessage(s string) string {
	sanitized := SanitizeTerminal(s)
	clean := ScrubSecretsRaw(sanitized)
	if len(clean) > MaxLogMessageBytes {
		return truncateUTF8(clean, MaxLogMessageBytes) + "...[truncated]"
	}
	return clean
}

// ScrubSecretsRaw performs single-pass O(N) credential redaction on s (capped at
// MaxSanitizeInputBytes).
func ScrubSecretsRaw(s string) string {
	s = truncateUTF8(s, MaxSanitizeInputBytes)
	if s == "" {
		return ""
	}

	var b strings.Builder
	b.Grow(len(s))

	n := len(s)
	for i := 0; i < n; {
		// 1. GitHub token prefixes: ghp_, gho_, ghu_, ghs_, ghr_, github_pat_
		if pfxLen := matchGitHubTokenPrefix(s[i:]); pfxLen > 0 && (i == 0 || !isTokenChar(s[i-1])) {
			j := i + pfxLen
			for j < n && isTokenChar(s[j]) {
				j++
			}
			if j > i+pfxLen {
				b.WriteString(s[i : i+pfxLen])
				b.WriteString("[REDACTED]")
				i = j
				continue
			}
		}

		// 2a. Authorization: token <secret>
		if hdrLen, secretStart, secretEnd := matchAuthTokenHeader(s[i:]); hdrLen > 0 && (i == 0 || !isAlphaASCII(s[i-1])) {
			b.WriteString(s[i : i+secretStart])
			b.WriteString("[REDACTED]")
			i += secretEnd
			continue
		}

		// 2b. Bearer <secret>
		if bearerLen := matchBearerPrefix(s[i:]); bearerLen > 0 && (i == 0 || !isAlphaASCII(s[i-1])) {
			j := i + bearerLen
			for j < n && s[j] == ' ' {
				j++
			}
			tokStart := j
			for j < n && isBearerSecretChar(s[j]) {
				j++
			}
			if j-tokStart >= 6 {
				b.WriteString(s[i : i+bearerLen])
				b.WriteString(" [REDACTED]")
				i = j
				continue
			}
		}

		// 2c. Key-value secret fields: access_token, refresh_token, client_secret (= or JSON ":"), and [?&]token=
		if prefixEnd, valEnd := matchSecretKeyValue(s, i); valEnd > prefixEnd {
			b.WriteString(s[i:prefixEnd])
			b.WriteString("[REDACTED]")
			i = valEnd
			continue
		}

		// 3. URL userinfo credentials: ://user:pass@host or ://token@host
		if i+3 <= n && s[i] == ':' && s[i+1] == '/' && s[i+2] == '/' {
			endAuth := i + 3
			atPos := -1
			for endAuth < n && !isAuthorityTerminator(s[endAuth]) {
				if s[endAuth] == '@' {
					atPos = endAuth
				}
				endAuth++
			}
			if atPos > i+3 {
				b.WriteString("://[REDACTED]@")
				i = atPos + 1
				continue
			}
			// Advance strictly past "://" (3 bytes) so any token inside the host/authority
			// span is still inspected by Rules 1-2. Because '/' is an authority terminator,
			// no byte is ever scanned by two "://" lookaheads, preserving strict O(N) time.
			b.WriteString("://")
			i += 3
			continue
		}

		b.WriteByte(s[i])
		i++
	}

	return b.String()
}

func matchGitHubTokenPrefix(rem string) int {
	if len(rem) >= 11 && rem[:11] == "github_pat_" {
		return 11
	}
	if len(rem) >= 4 && rem[0] == 'g' && rem[1] == 'h' && rem[3] == '_' {
		switch rem[2] {
		case 'p', 'o', 'u', 's', 'r':
			return 4
		}
	}
	return 0
}

func matchBearerPrefix(rem string) int {
	if len(rem) < 7 {
		return 0
	}
	if asciiHasPrefixFold(rem, "bearer") && rem[6] == ' ' {
		return 6
	}
	return 0
}

// matchAuthTokenHeader matches "Authorization: token <secret>" (case-insensitive)
// without false-positiving prose status messages like "Token cached to ...".
func matchAuthTokenHeader(rem string) (hdrLen, secretStart, secretEnd int) {
	const authKey = "authorization:"
	if !asciiHasPrefixFold(rem, authKey) {
		return 0, 0, 0
	}
	j := len(authKey)
	for j < len(rem) && rem[j] == ' ' {
		j++
	}
	if !asciiHasPrefixFold(rem[j:], "token ") {
		return 0, 0, 0
	}
	j += len("token ")
	for j < len(rem) && rem[j] == ' ' {
		j++
	}
	start := j
	for j < len(rem) && isBearerSecretChar(rem[j]) {
		j++
	}
	if j-start < 6 {
		return 0, 0, 0
	}
	return start, start, j
}

// matchSecretKeyValue matches:
//   - (access_token|refresh_token|client_secret)=<secret>
//   - (access_token|refresh_token|client_secret)"\s*:\s*"<secret>
//   - [?&]token=<secret>
func matchSecretKeyValue(s string, i int) (prefixEnd, valEnd int) {
	rem := s[i:]
	if len(rem) >= 7 && (rem[0] == '?' || rem[0] == '&') && asciiHasPrefixFold(rem[1:], "token=") {
		start := i + 7
		end := start
		for end < len(s) && isBearerSecretChar(s[end]) {
			end++
		}
		if end-start >= 4 {
			return start, end
		}
		return 0, 0
	}

	if i > 0 && isTokenChar(s[i-1]) {
		return 0, 0
	}

	var keyLen int
	switch {
	case asciiHasPrefixFold(rem, "access_token"):
		keyLen = len("access_token")
	case asciiHasPrefixFold(rem, "refresh_token"):
		keyLen = len("refresh_token")
	case asciiHasPrefixFold(rem, "client_secret"):
		keyLen = len("client_secret")
	default:
		return 0, 0
	}

	j := i + keyLen
	if j < len(s) && s[j] == '=' {
		start := j + 1
		end := start
		for end < len(s) && isBearerSecretChar(s[end]) {
			end++
		}
		if end-start >= 4 {
			return start, end
		}
		return 0, 0
	}

	// JSON key-value: access_token":"<secret>" (the opening quote precedes i)
	if j < len(s) && s[j] == '"' {
		j++
		for j < len(s) && s[j] == ' ' {
			j++
		}
		if j >= len(s) || s[j] != ':' {
			return 0, 0
		}
		j++
		for j < len(s) && s[j] == ' ' {
			j++
		}
		if j >= len(s) || s[j] != '"' {
			return 0, 0
		}
		start := j + 1
		end := start
		for end < len(s) && isBearerSecretChar(s[end]) {
			end++
		}
		if end-start >= 4 {
			return start, end
		}
	}
	return 0, 0
}

func asciiHasPrefixFold(s, lowerPrefix string) bool {
	if len(s) < len(lowerPrefix) {
		return false
	}
	for i := 0; i < len(lowerPrefix); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerPrefix[i] {
			return false
		}
	}
	return true
}

func isAlphaASCII(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isTokenChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func isBearerSecretChar(c byte) bool {
	return c > 0x20 && c < 0x7f &&
		c != '"' && c != '\'' && c != '\\' &&
		c != ',' && c != ';' && c != '&' &&
		c != ')' && c != ']' && c != '}' && c != '>'
}

func isAuthorityTerminator(c byte) bool {
	return c <= 0x20 || c == '/' || c == '?' || c == '#' || c == '"' || c == '\''
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
