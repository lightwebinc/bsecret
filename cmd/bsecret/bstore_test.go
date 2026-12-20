package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// fakeGateway is a stand-in bstore S3 gateway: objects by path, each
// request held to carry a SigV4 Authorization under the access key.
type fakeGateway struct {
	mu      sync.Mutex
	objects map[string][]byte
	puts    int
}

func (g *fakeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKEXAMPLE/") || r.Header.Get("X-Amz-Date") == "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		g.objects[r.URL.Path] = b
		g.puts++
	case http.MethodGet:
		b, ok := g.objects[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "<Error><Code>NoSuchKey</Code></Error>")
			return
		}
		_, _ = w.Write(b)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// A large secret kept in a bstore bucket: the owner's put writes its
// ciphertext to the gateway under its hash, a member reads it back through
// the gateway, bytes the gateway substitutes are refused by the record's
// hash, and the secret key is never printed.
func TestLargeSecretInBstore(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	gw := &fakeGateway{objects: map[string][]byte{}}
	srv := httptest.NewServer(gw)
	defer srv.Close()
	const secret = "an-example-gateway-secret-0001"
	secretFile := filepath.Join(h.dir, "bstore-secret")
	if err := os.WriteFile(secretFile, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := "bstore:" + srv.URL + "/example_secrets_hmqzvtkwrx"
	h.env["BSECRET_CONTENT"] = src
	h.env["BSECRET_BSTORE_ACCESS_KEY"] = "AKEXAMPLE"
	// Without the secret file the bucket cannot be written.
	big := strings.Repeat("0123456789abcdef", 2500)
	h.want(h.run("org", big, "put", "blob/archive"), exitUsage, "bstore_secret_file")
	h.env["BSECRET_BSTORE_SECRET_FILE"] = secretFile
	r := h.put("blob/archive", big)
	m := regexp.MustCompile(`(?m)^stored  (bstore:\S+/example_secrets_hmqzvtkwrx/([0-9a-f]{64})) \((\d+) bytes of ciphertext, in bstore\)$`).FindStringSubmatch(r.stdout)
	if m == nil {
		t.Fatalf("put of a large secret:\n%s\n%s", r.stdout, r.stderr)
	}
	key := "/example-secrets-hmqzvtkwrx/" + m[2]
	if _, ok := gw.objects[key]; !ok || gw.puts != 1 {
		t.Fatalf("the gateway holds %d object(s), not %s", len(gw.objects), key)
	}
	got := h.must("alice", "get", "blob/archive")
	if got.stdout != big {
		t.Fatalf("a member's read through bstore: %d bytes\n%s", len(got.stdout), got.stderr)
	}
	d := h.must("org", "doctor")
	if !strings.Contains(d.stdout, "bstore      access key AKEXAMPLE") {
		t.Fatalf("doctor:\n%s", d.stdout)
	}
	for _, out := range []string{r.stdout, r.stderr, got.stderr, d.stdout, d.stderr} {
		if strings.Contains(out, secret) {
			t.Fatal("the gateway's secret key was printed")
		}
	}
	// Substituted at the gateway: refused by the record's hash.
	gw.mu.Lock()
	bad := append([]byte(nil), gw.objects[key]...)
	bad[100] ^= 1
	gw.objects[key] = bad
	gw.mu.Unlock()
	r = h.run("alice", "", "get", "blob/archive")
	h.want(r, exitRefused, "is not the one the record names")
	if r.stdout != "" {
		t.Fatal("a substituted ciphertext was opened")
	}
	// A secret file open to others is refused, and doctor says so.
	if err := os.Chmod(secretFile, 0o644); err != nil {
		t.Fatal(err)
	}
	d = h.must("org", "doctor")
	if !strings.Contains(d.stdout, "bstore      WARNING: bstore_secret_file "+secretFile+" is open to its group or others") {
		t.Fatalf("doctor on a 0644 secret file:\n%s", d.stdout)
	}
	h.want(h.run("org", big+"x", "put", "blob/other"), exitUsage, "chmod 600")
	// A gateway over plain http on a host that is not loopback.
	h.env["BSECRET_CONTENT"] = "bstore:http://gw.example/example_secrets_hmqzvtkwrx"
	if d = h.must("org", "doctor"); !strings.Contains(d.stdout, "NOT USABLE: http://gw.example is plain http") {
		t.Fatalf("doctor on plain http:\n%s", d.stdout)
	}
	h.env["BSECRET_BSTORE_INSECURE"] = "true"
	if d = h.must("org", "doctor"); !strings.Contains(d.stdout, "WARNING: http://gw.example is plain http (bstore_insecure = true)") {
		t.Fatalf("doctor on allowed plain http:\n%s", d.stdout)
	}
}
