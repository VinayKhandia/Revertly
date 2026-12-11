package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	// ApprovalTokenPrefix identifies per-install Revertly Approval Plane bearer tokens.
	// #nosec G101 -- token format prefix constant, not an embedded credential
	ApprovalTokenPrefix = "rvt_appr_"
	// AgentTokenPrefix identifies per-run or daemon Revertly Agent Plane bearer tokens.
	// #nosec G101 -- token format prefix constant, not an embedded credential
	AgentTokenPrefix = "rvt_agent_"
)

// ErrUnsafeTokenFile is returned when an approval token file has insecure permissions or is a symlink.
var ErrUnsafeTokenFile = errors.New("approval token file has unsafe permissions or symlink")

// ApprovalTokenPath returns the default per-install approval token path under stateDir.
func ApprovalTokenPath(stateDir string) string {
	return filepath.Join(filepath.Clean(stateDir), "tokens", "approval.token")
}

// GenerateApprovalToken returns a fresh 256-bit cryptographically random Approval Plane token.
func GenerateApprovalToken() (string, error) {
	return randomPrefixedToken(ApprovalTokenPrefix)
}

// GenerateAgentToken returns a fresh 256-bit cryptographically random Agent Plane token.
func GenerateAgentToken() (string, error) {
	return randomPrefixedToken(AgentTokenPrefix)
}

// TokenFingerprint returns a non-secret short SHA-256 fingerprint suitable for logs and ledger entries.
func TokenFingerprint(token string) string {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return "tok-empty"
	}
	sum := sha256.Sum256([]byte(trimmed))
	return "tok-" + hex.EncodeToString(sum[:6])
}

// LoadOrCreateApprovalToken loads the 0600 per-install approval token under stateDir or creates a new one.
func LoadOrCreateApprovalToken(stateDir string) (token string, created bool, err error) {
	tokPath := ApprovalTokenPath(stateDir)
	tok, loadErr := LoadApprovalToken(stateDir)
	if loadErr == nil {
		return tok, false, nil
	}
	if !errors.Is(loadErr, os.ErrNotExist) {
		return "", false, loadErr
	}

	fresh, err := GenerateApprovalToken()
	if err != nil {
		return "", false, err
	}
	if err := writeSecretTokenFile(tokPath, fresh); err != nil {
		return "", false, err
	}
	return fresh, true, nil
}

// LoadApprovalToken reads the per-install approval token after verifying strict 0600 non-symlink permissions.
func LoadApprovalToken(stateDir string) (string, error) {
	tokPath := ApprovalTokenPath(stateDir)
	info, err := os.Lstat(tokPath)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: symlink at %s", ErrUnsafeTokenFile, tokPath)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: non-regular file %s", ErrUnsafeTokenFile, tokPath)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%w: mode %o allows group/other access on %s", ErrUnsafeTokenFile, info.Mode().Perm(), tokPath)
	}

	dirPath := filepath.Dir(tokPath)
	dirInfo, err := os.Lstat(dirPath)
	if err != nil {
		return "", err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || dirInfo.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%w: directory %s has unsafe mode %o", ErrUnsafeTokenFile, dirPath, dirInfo.Mode().Perm())
	}

	root, err := os.OpenRoot(dirPath)
	if err != nil {
		return "", fmt.Errorf("open token dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	raw, err := root.ReadFile(filepath.Base(tokPath))
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", fmt.Errorf("%w: empty token in %s", ErrUnsafeTokenFile, tokPath)
	}
	return tok, nil
}

// RotateApprovalToken generates a new per-install approval token and atomically replaces the 0600 token file.
func RotateApprovalToken(stateDir string) (string, error) {
	tokPath := ApprovalTokenPath(stateDir)
	if info, err := os.Lstat(tokPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: symlink at %s", ErrUnsafeTokenFile, tokPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	fresh, err := GenerateApprovalToken()
	if err != nil {
		return "", err
	}
	if err := writeSecretTokenFile(tokPath, fresh); err != nil {
		return "", err
	}
	return fresh, nil
}

func randomPrefixedToken(prefix string) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}

func writeSecretTokenFile(tokPath, token string) error {
	cleanPath := filepath.Clean(tokPath)
	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create token directory: %w", err)
	}
	// #nosec G302 -- directory requires 0700 owner execute/search permission
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("chmod token directory: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open token directory root: %w", err)
	}
	defer func() { _ = root.Close() }()

	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fmt.Errorf("generate temp suffix: %w", err)
	}
	tmpName := ".approval.token.tmp-" + hex.EncodeToString(suffix[:])
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create temp token file: %w", err)
	}
	cleanupTmp := func() {
		_ = root.Remove(tmpName)
	}
	if _, err := f.WriteString(token + "\n"); err != nil {
		_ = f.Close()
		cleanupTmp()
		return fmt.Errorf("write token file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanupTmp()
		return fmt.Errorf("sync token file: %w", err)
	}
	if err := f.Close(); err != nil {
		cleanupTmp()
		return fmt.Errorf("close token file: %w", err)
	}
	if err := os.Chmod(filepath.Join(dir, tmpName), 0o600); err != nil {
		cleanupTmp()
		return fmt.Errorf("chmod temp token file: %w", err)
	}
	if err := os.Rename(filepath.Join(dir, tmpName), cleanPath); err != nil {
		cleanupTmp()
		return fmt.Errorf("install token file: %w", err)
	}
	return nil
}
