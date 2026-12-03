// Package keys generates SSH key pairs for the agent's VMs, validates the
// public keys the agent imports, and stores private keys in a directory that
// only the user can enter. The private key goes to a file and nowhere else:
// it is never held in a value that is returned, logged or printed.
package keys

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Type is the type of a generated key.
type Type string

// The types of key the server generates.
const (
	Ed25519 Type = "ed25519"
	RSA4096 Type = "rsa-4096"
)

// ErrExists is what creating a key pair returns when a file of that name is
// already in the key directory.
var ErrExists = errors.New("a key file of that name already exists")

// MaxPublicKeySize bounds a public key, as text or as a file.
const MaxPublicKeySize = 8192

// minRSABits is the shortest RSA key accepted on import.
const minRSABits = 3072

var namePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)

// ValidateName checks the name of a key pair. The pattern has no '.', '/' or
// control character, so a name cannot lead out of the key directory or end in
// ".pub".
func ValidateName(name string) error {
	if !namePattern.MatchString(name) {
		return errors.New("a key name starts with a lower case letter and has 2 to 64 lower case letters, digits, '_' or '-'")
	}
	return nil
}

// Pair describes a generated key pair. It holds the public half and where the
// private half was written, never the private key.
type Pair struct {
	// Name is the name of the pair; it names the files.
	Name string
	// Type is the type of the key.
	Type Type
	// PublicKey is the public key as an authorized_keys line, without comment.
	PublicKey string
	// Fingerprint is the SHA256 fingerprint of the public key.
	Fingerprint string
	// PrivateKeyPath and PublicKeyPath are the files.
	PrivateKeyPath, PublicKeyPath string
}

// Store is a directory of key pairs: mode 0700, not a symlink, and every
// file is created through a handle confined to it.
type Store struct {
	dir string
}

// NewStore opens the key directory, creating it (0700) if it does not exist,
// and refuses one that is a symlink or that others can enter.
func NewStore(dir string) (*Store, error) {
	dir = filepath.Clean(dir)
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("creating the key directory: %w", err)
		}
	}
	info, err := os.Lstat(dir)
	switch {
	case err != nil:
		return nil, fmt.Errorf("the key directory: %w", err)
	case info.Mode()&fs.ModeSymlink != 0:
		return nil, fmt.Errorf("the key directory %s is a symlink: refused", dir)
	case !info.IsDir():
		return nil, fmt.Errorf("the key directory %s is not a directory", dir)
	case info.Mode().Perm() != 0o700:
		return nil, fmt.Errorf("the key directory %s must be accessible by its owner only (mode 0700, found %04o): run chmod 700 %s", dir, info.Mode().Perm(), dir)
	}
	return &Store{dir: dir}, nil
}

// Dir is the key directory.
func (s *Store) Dir() string { return s.dir }

// Create generates a key pair and writes both halves, never overwriting. If
// either file exists, or the public half cannot be written, nothing is left.
func (s *Store) Create(name string, typ Type) (*Pair, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	private, public, err := generate(typ)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(private, name)
	if err != nil {
		return nil, fmt.Errorf("encoding the private key: %w", err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public)))

	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return nil, fmt.Errorf("opening the key directory: %w", err)
	}
	defer root.Close() //nolint:errcheck // a read-only handle on a directory

	if err := writeNew(root, name, pem.EncodeToMemory(block)); err != nil {
		return nil, err
	}
	if err := writeNew(root, name+".pub", []byte(line+" "+name+"\n")); err != nil {
		_ = root.Remove(name) // no private key without its pair
		return nil, err
	}
	return &Pair{
		Name: name, Type: typ, PublicKey: line, Fingerprint: ssh.FingerprintSHA256(public),
		PrivateKeyPath: filepath.Join(s.dir, name), PublicKeyPath: filepath.Join(s.dir, name+".pub"),
	}, nil
}

// writeNew creates a file that must not exist (a symlink at its place counts as
// existing: O_EXCL does not follow it), mode 0600.
func writeNew(root *os.Root, name string, data []byte) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("key file %s: it is never overwritten: %w", name, ErrExists)
		}
		return fmt.Errorf("creating %s: %w", name, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = root.Remove(name)
		return fmt.Errorf("writing %s: %w", name, err)
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(name)
		return fmt.Errorf("closing %s: %w", name, err)
	}
	return nil
}

// Remove deletes both files of a pair; files that are not there are fine.
func (s *Store) Remove(name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return fmt.Errorf("opening the key directory: %w", err)
	}
	defer root.Close() //nolint:errcheck // a read-only handle on a directory
	for _, file := range []string{name, name + ".pub"} {
		if err := root.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("removing %s: %w", file, err)
		}
	}
	return nil
}

// generate makes a key pair of the given type.
func generate(typ Type) (any, ssh.PublicKey, error) {
	switch typ {
	case Ed25519:
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("generating the key: %w", err)
		}
		sshPublic, err := ssh.NewPublicKey(public)
		return private, sshPublic, err
	case RSA4096:
		private, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return nil, nil, fmt.Errorf("generating the key: %w", err)
		}
		sshPublic, err := ssh.NewPublicKey(&private.PublicKey)
		return private, sshPublic, err
	}
	return nil, nil, fmt.Errorf("key type %q is not supported (use %s or %s)", typ, Ed25519, RSA4096)
}

// PublicKey is a validated public key.
type PublicKey struct {
	// Type is the SSH name of the key type.
	Type string
	// Fingerprint is the SHA256 fingerprint.
	Fingerprint string
	// Line is the canonical authorized_keys line, without comment.
	Line string
}

// acceptedTypes are the SSH key types accepted on import; DSA is not among
// them, and neither are certificates.
var acceptedTypes = map[string]bool{
	ssh.KeyAlgoED25519:    true,
	ssh.KeyAlgoRSA:        true,
	ssh.KeyAlgoECDSA256:   true,
	ssh.KeyAlgoECDSA384:   true,
	ssh.KeyAlgoECDSA521:   true,
	ssh.KeyAlgoSKED25519:  true,
	ssh.KeyAlgoSKECDSA256: true,
}

// ParsePublicKey validates an authorized_keys line: a single line, a single
// key of an accepted type and strength, no options. A rejection never quotes
// the input, which may be a private key pasted by mistake.
func ParsePublicKey(text string) (*PublicKey, error) {
	if len(text) > MaxPublicKeySize {
		return nil, errors.New("the public key is too long")
	}
	if strings.Contains(strings.ToUpper(text), "PRIVATE KEY") {
		return nil, errors.New("this is a private key: only a public key may be imported (nothing of it was kept)")
	}
	text = strings.TrimSuffix(strings.TrimSuffix(text, "\n"), "\r")
	if strings.ContainsAny(text, "\n\r\x00") {
		return nil, errors.New("a public key is a single line without control characters")
	}
	if strings.TrimSpace(text) == "" {
		return nil, errors.New("the public key is empty")
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil {
		return nil, errors.New("this is not a valid OpenSSH public key")
	}
	if len(options) > 0 {
		return nil, errors.New("authorized_keys options are not accepted")
	}
	if len(strings.TrimSpace(string(rest))) > 0 {
		return nil, errors.New("a public key is a single line")
	}
	if !acceptedTypes[key.Type()] {
		return nil, fmt.Errorf("key type %s is not accepted (use ed25519, rsa of at least %d bits, or ecdsa)", safeType(key.Type()), minRSABits)
	}
	if key.Type() == ssh.KeyAlgoRSA {
		crypto, ok := key.(ssh.CryptoPublicKey)
		if !ok {
			return nil, errors.New("this RSA key cannot be inspected")
		}
		if rsaKey, ok := crypto.CryptoPublicKey().(*rsa.PublicKey); !ok || rsaKey.N.BitLen() < minRSABits {
			return nil, fmt.Errorf("RSA keys shorter than %d bits are not accepted", minRSABits)
		}
	}
	return &PublicKey{
		Type:        key.Type(),
		Fingerprint: ssh.FingerprintSHA256(key),
		Line:        strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
	}, nil
}

// safeType renders a type name for an error: it comes from the input, so only
// the characters a type name has survive.
func safeType(t string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '@' || r == '.' || r == '_' {
			return r
		}
		return -1
	}, t)
}

// ReadPublicKeyFile reads and validates a public key file that lies inside one
// of the allowed directories. It opens the file through a handle confined to
// the directory, so that '..' and a symlink out of it cannot reach another
// file.
func ReadPublicKeyFile(path string, allowedDirs []string) (*PublicKey, error) {
	if path == "" || strings.ContainsRune(path, 0) || !filepath.IsAbs(path) {
		return nil, errors.New("the public key path must be an absolute path")
	}
	path = filepath.Clean(path)
	lastErr := errors.New("no directory is allowed to hold public keys: set policy.allowed_public_key_dirs")
	for _, dir := range allowedDirs {
		dir = filepath.Clean(dir)
		rel, err := filepath.Rel(dir, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			lastErr = errors.New("the public key file is not in an allowed directory")
			continue
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			lastErr = fmt.Errorf("opening an allowed directory: %w", err)
			continue
		}
		key, err := readFrom(root, rel)
		_ = root.Close()
		if err != nil {
			return nil, err
		}
		return key, nil
	}
	return nil, lastErr
}

func readFrom(root *os.Root, rel string) (*PublicKey, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, fmt.Errorf("opening the public key file: %w", err)
	}
	defer f.Close() //nolint:errcheck // read only
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspecting the public key file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("the public key path is not a regular file")
	}
	if info.Size() > MaxPublicKeySize {
		return nil, errors.New("the public key file is too large")
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxPublicKeySize+1))
	if err != nil {
		return nil, fmt.Errorf("reading the public key file: %w", err)
	}
	return ParsePublicKey(string(data))
}
