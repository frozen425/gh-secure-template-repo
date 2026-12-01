package auth

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const (
	configDirName     = "gh-secure"
	tokenFileName     = "token.json"
	maxTokenFileBytes = 64 << 10 // 64 KiB ceiling on cached token files
)

// CachedToken is the token structure persisted to disk.
type CachedToken struct {
	AccessToken string    `json:"access_token"`
	TokenType   string    `json:"token_type"`
	Scope       string    `json:"scope"`
	CreatedAt   time.Time `json:"created_at"`
}

// TokenStore manages reading and writing tokens confined to a local config directory.
type TokenStore struct {
	dir string
}

// NewTokenStore creates a store rooted at <UserConfigDir>/gh-secure.
func NewTokenStore() (*TokenStore, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return nil, fmt.Errorf("cannot determine config directory: %w", err)
	}
	return NewTokenStoreWithDir(filepath.Join(configDir, configDirName)), nil
}

// NewTokenStoreWithDir creates a TokenStore rooted at an explicit directory.
func NewTokenStoreWithDir(dir string) *TokenStore {
	return &TokenStore{dir: dir}
}

func (s *TokenStore) tokenPath() string {
	return filepath.Join(s.dir, tokenFileName)
}

func (s *TokenStore) openConfinedRoot(create bool) (*os.Root, error) {
	if s.dir == "" {
		return nil, errors.New("empty token store directory")
	}
	fi, err := os.Lstat(s.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if !create {
				return nil, os.ErrNotExist
			}
			if mkErr := os.MkdirAll(s.dir, 0700); mkErr != nil {
				return nil, fmt.Errorf("creating config directory: %w", mkErr)
			}
			fi, err = os.Lstat(s.dir)
		}
		if err != nil {
			return nil, fmt.Errorf("inspecting config directory: %w", err)
		}
	}

	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, fmt.Errorf("config path %q must be a real directory, not a symlink or file", s.dir)
	}

	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		if chErr := os.Chmod(s.dir, 0700); chErr != nil {
			return nil, fmt.Errorf("tightening config directory permissions: %w", chErr)
		}
	}

	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return nil, fmt.Errorf("opening confined config directory: %w", err)
	}
	return root, nil
}

// Save atomically persists a token to disk inside an *os.Root-confined 0700 directory
// with 0600 file permissions, rejecting symlinks on both the directory and leaf file.
func (s *TokenStore) Save(token *TokenResponse) error {
	if token == nil || token.AccessToken == "" {
		return errors.New("cannot save empty token")
	}

	root, err := s.openConfinedRoot(true)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	if tfi, lErr := root.Lstat(tokenFileName); lErr == nil {
		if tfi.Mode()&os.ModeSymlink != 0 || !tfi.Mode().IsRegular() {
			return errors.New("refusing to overwrite symlink or non-regular token file")
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return fmt.Errorf("inspecting existing token file: %w", lErr)
	}

	cached := CachedToken{
		AccessToken: token.AccessToken,
		TokenType:   token.TokenType,
		Scope:       token.Scope,
		CreatedAt:   time.Now().UTC(),
	}

	data, err := json.MarshalIndent(cached, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling token: %w", err)
	}

	var nonce [8]byte
	if _, rErr := rand.Read(nonce[:]); rErr != nil {
		return fmt.Errorf("generating temp file nonce: %w", rErr)
	}
	tmpName := ".token-" + hex.EncodeToString(nonce[:]) + ".tmp"

	tmp, err := root.OpenFile(tmpName, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("creating temp token file: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = root.Remove(tmpName)
		}
	}()

	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0600); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("setting token file permissions: %w", err)
		}
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing temp token file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing temp token file: %w", err)
	}

	if err := root.Rename(tmpName, tokenFileName); err != nil {
		return fmt.Errorf("renaming temp token file: %w", err)
	}
	cleanupTmp = false
	return nil
}

// Load reads a cached token from disk inside an *os.Root-confined directory,
// rejecting symlinks, non-regular files (FIFOs/devices), and files > 64 KiB.
func (s *TokenStore) Load() (*CachedToken, error) {
	root, err := s.openConfinedRoot(false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = root.Close() }()

	tfi, err := root.Lstat(tokenFileName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("inspecting token file: %w", err)
	}
	if tfi.Mode()&os.ModeSymlink != 0 || !tfi.Mode().IsRegular() {
		return nil, errors.New("token file must be a regular non-symlink file")
	}
	if tfi.Size() > maxTokenFileBytes {
		return nil, fmt.Errorf("token file exceeds %d-byte limit", maxTokenFileBytes)
	}

	f, err := root.Open(tokenFileName)
	if err != nil {
		return nil, fmt.Errorf("opening token file: %w", err)
	}
	defer func() { _ = f.Close() }()

	ffi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("statting open token file: %w", err)
	}
	if !ffi.Mode().IsRegular() || ffi.Size() > maxTokenFileBytes {
		return nil, errors.New("invalid open token file type or size")
	}

	data, err := io.ReadAll(io.LimitReader(f, maxTokenFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading token file: %w", err)
	}
	if len(data) > maxTokenFileBytes {
		return nil, fmt.Errorf("token file exceeds %d-byte limit", maxTokenFileBytes)
	}

	var cached CachedToken
	if err := json.Unmarshal(data, &cached); err != nil {
		return nil, fmt.Errorf("parsing token file: %w", err)
	}

	if cached.AccessToken == "" {
		return nil, nil
	}

	return &cached, nil
}

// Clear removes the cached token inside an *os.Root-confined directory,
// rejecting symlinks on both the directory and leaf file.
func (s *TokenStore) Clear() error {
	root, err := s.openConfinedRoot(false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = root.Close() }()

	tfi, lErr := root.Lstat(tokenFileName)
	if lErr != nil {
		if errors.Is(lErr, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("inspecting token file before removal: %w", lErr)
	}
	if tfi.Mode()&os.ModeSymlink != 0 || tfi.IsDir() {
		return errors.New("refusing to remove symlink or directory at token file path")
	}

	if rErr := root.Remove(tokenFileName); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
		return fmt.Errorf("removing token file: %w", rErr)
	}
	return nil
}

// Path returns the token file path (for display purposes).
func (s *TokenStore) Path() string {
	return s.tokenPath()
}
