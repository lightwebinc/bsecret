package vread

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/lightwebinc/bcommon/bstoreclient"

	"github.com/lightwebinc/bsecret/internal/config"
)

// Store is where ciphertexts that are not carried in their records are
// kept (docs/spec.md section 5.4): bstore buckets, directories and http(s)
// base URLs, each holding a ciphertext under the lowercase hex of its
// SHA-256. A bstore bucket (bstore:<gateway URL>/<bucket>) is read and
// written through the gateway, by bcommon's bstoreclient: the object's key
// is the hash, and bstore's providers hold and prove the bytes. A
// directory is the owner's to serve, under BRC-26, where its locator is
// the uhrp:// form of the same hash. Whatever a source serves is held to
// the record's hash and length.
type Store struct {
	// Sources are bstore buckets, directories and http(s) base URLs, tried
	// in order.
	Sources []string
	// Max is the most bytes a reader fetches for one ciphertext.
	Max  int
	HTTP *http.Client
	// Bstore is the access key the bstore sources are signed with.
	Bstore BstoreAuth

	mu      sync.Mutex
	clients map[string]*bstoreclient.Client

	// wrong is, by hash, the source whose bytes Get returned although they
	// are not the ciphertext asked for.
	wrong map[[32]byte]string
}

// Served names the source whose bytes the last Get of hash returned when
// no source served the ciphertext itself, or "": the store a reader's hash
// check names.
func (s *Store) Served(hash [32]byte) string {
	if s == nil {
		return ""
	}
	return s.wrong[hash]
}

// BstoreAuth is an access key of a bstore gateway: the key, the file that
// holds its secret, and the region the gateway signs for (us-east-1 if
// empty). The secret is read from the file when a bstore source is first
// used, and is never printed.
type BstoreAuth struct {
	AccessKey  string
	SecretFile string
	Region     string
	// Insecure takes plain http to a gateway that is not loopback.
	Insecure bool
}

// ReadSecretFile reads a bstore secret file, refusing one that is not a
// regular file (a symbolic link included) or that its group or others may
// read or write: a secret anyone else on the machine can read, or swap, is
// no secret. Every refusal names the path, never the content.
func ReadSecretFile(path string) (string, error) {
	li, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("bstore_secret_file: %w", err)
	}
	if !li.Mode().IsRegular() {
		return "", fmt.Errorf("bstore_secret_file %s is not a regular file (a symbolic link is refused): name the file itself", path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // the configured secret file
	if err != nil {
		return "", fmt.Errorf("bstore_secret_file: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("bstore_secret_file: %w", err)
	}
	if !fi.Mode().IsRegular() || !os.SameFile(li, fi) {
		return "", fmt.Errorf("bstore_secret_file %s changed while it was opened", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("bstore_secret_file %s is open to its group or others (mode %04o): chmod 600 %s", path, fi.Mode().Perm(), path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSecretFile))
	if err != nil {
		return "", fmt.Errorf("bstore_secret_file: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// maxSecretFile bounds the secret file's read; a gateway's secret is at
// most 256 characters.
const maxSecretFile = 4096

func isURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

func isBstore(s string) bool { return strings.HasPrefix(s, config.BstorePrefix) }

// Dir is the first directory among the sources.
func (s *Store) Dir() string {
	for _, src := range s.Sources {
		if !isURL(src) && !isBstore(src) {
			return src
		}
	}
	return ""
}

// Target is where a writer stores: the first source that is a bstore
// bucket or a directory, or "".
func (s *Store) Target() string {
	for _, src := range s.Sources {
		if !isURL(src) {
			return src
		}
	}
	return ""
}

// bstore is the client and bucket of a bstore source, its client made once
// per gateway.
func (s *Store) bstore(src string) (*bstoreclient.Client, string, error) {
	endpoint, bucket, err := config.ParseBstore(src)
	if err != nil {
		return nil, "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.clients[endpoint]; ok {
		return c, bucket, nil
	}
	if s.Bstore.AccessKey == "" || s.Bstore.SecretFile == "" {
		return nil, "", errors.New("a bstore content source needs an access key (config keys bstore_access_key and bstore_secret_file)")
	}
	secret, err := ReadSecretFile(s.Bstore.SecretFile)
	if err != nil {
		return nil, "", err
	}
	c, err := bstoreclient.New(bstoreclient.Config{Endpoint: endpoint, Region: s.Bstore.Region, AllowInsecure: s.Bstore.Insecure,
		AccessKey: s.Bstore.AccessKey, SecretKey: bstoreclient.NewSecret(secret), HTTP: s.HTTP})
	if err != nil {
		return nil, "", err
	}
	if s.clients == nil {
		s.clients = map[string]*bstoreclient.Client{}
	}
	s.clients[endpoint] = c
	return c, bucket, nil
}

// Put stores a ciphertext in the first bstore bucket or directory among
// the sources, under its hash, and returns where: the bucket's object
// (bstore:<gateway>/<bucket>/<hash>) or the file's path. A file that
// exists holds the same bytes, so it is left; a bstore put of the same
// bytes under the same key is the same object.
func (s *Store) Put(ctx context.Context, ct []byte) (string, error) {
	dir := s.Target()
	if dir == "" {
		return "", errors.New("no content target configured (config key content): a ciphertext too large to be carried is written to a bstore bucket or a directory there")
	}
	if isBstore(dir) {
		c, bucket, err := s.bstore(dir)
		if err != nil {
			return "", err
		}
		h := sha256.Sum256(ct)
		key := hex.EncodeToString(h[:])
		if err := c.Put(ctx, bucket, key, ct, "application/octet-stream"); err != nil {
			return "", err
		}
		return strings.TrimRight(dir, "/") + "/" + key, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // ciphertext is public
		return "", err
	}
	h := sha256.Sum256(ct)
	p := filepath.Join(dir, hex.EncodeToString(h[:]))
	if _, err := os.Stat(p); err == nil {
		return p, nil
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return "", err
	}
	if _, err := tmp.Write(ct); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil { //nolint:gosec // ciphertext is public
		_ = os.Remove(tmp.Name())
		return "", err
	}
	return p, os.Rename(tmp.Name(), p)
}

// Get fetches the ciphertext of hash, of length bytes, from the first
// source that serves exactly it: every source's bytes are held to the
// length and the hash the record names before they are taken, so a source
// that serves other bytes, or cuts them, is passed over and the next is
// tried. A length over the reader's budget is refused before anything is
// fetched, and no source is read past length: a record is a fetch
// instruction, and a reader bounds it. When no source serves the
// ciphertext and one served other bytes, those are returned, so that the
// reader's own check names the failure (hash) rather than an absence, and
// Served names the source they came from.
func (s *Store) Get(ctx context.Context, hash [32]byte, length uint64) ([]byte, error) {
	if s == nil || len(s.Sources) == 0 {
		return nil, fmt.Errorf("%w: none is configured (config key content)", ErrUnavailable)
	}
	if s.Max > 0 && length > uint64(s.Max) {
		return nil, fmt.Errorf("the record names a ciphertext of %d bytes, over this reader's fetch budget of %d (config key max_fetch)", length, s.Max)
	}
	name := hex.EncodeToString(hash[:])
	var last error
	var wrong []byte
	var from string
	delete(s.wrong, hash)
	for _, src := range s.Sources {
		var b []byte
		var err error
		switch {
		case isBstore(src):
			b, err = s.fetchBstore(ctx, src, name, length)
		case isURL(src):
			b, err = s.fetch(ctx, strings.TrimRight(src, "/")+"/"+name, length)
		default:
			b, err = readBounded(filepath.Join(src, name), length)
		}
		if err != nil {
			last = err
			continue
		}
		if uint64(len(b)) == length && sha256.Sum256(b) == hash {
			return b, nil
		}
		if wrong == nil {
			wrong, from = b, src
		}
	}
	if wrong != nil {
		if s.wrong == nil {
			s.wrong = map[[32]byte]string{}
		}
		s.wrong[hash] = from
		return wrong, nil
	}
	return nil, fmt.Errorf("%w: %v", ErrUnavailable, last)
}

// fetchBstore reads the object name from a bstore source, bounded by
// length: an object over it is not read.
func (s *Store) fetchBstore(ctx context.Context, src, name string, length uint64) ([]byte, error) {
	c, bucket, err := s.bstore(src)
	if err != nil {
		return nil, err
	}
	return c.Get(ctx, bucket, name, int64(length)) //nolint:gosec // bounded by the record bound, far below 2^63
}

func readBounded(path string, length uint64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // a configured content directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, int64(length)+1)) //nolint:gosec // bounded by the record bound
}

func (s *Store) fetch(ctx context.Context, url string, length uint64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	hc := s.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: status %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, int64(length)+1)) //nolint:gosec // bounded by the record bound
}
