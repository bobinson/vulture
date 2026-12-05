package gitutil

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/pkg/netguard"
)

// These tests pin the current behaviour of ValidateGitURL and
// ValidateCloneURL, so a change in their shape cannot change what they do.

// recordHost answers every lookup with ip and remembers the host it was asked.
func recordHost(ip string, got *string) netguard.Resolver {
	return func(_ context.Context, host string) ([]net.IP, error) {
		*got = host
		return []net.IP{net.ParseIP(ip)}, nil
	}
}

var sshKey = &model.GitCredentials{Type: "ssh_key"}

func TestValidateGitURL_Characterization(t *testing.T) {
	cases := []struct {
		raw     string
		creds   *model.GitCredentials
		wantErr string // "" means no error
	}{
		{"EXT::sh -c x", sshKey, "ext:: git transport is not allowed"},
		{"git@github.com:o/r.git", nil, "SSH shorthand URLs are not allowed; use https://"},
		{"git@github.com:o/r.git", &model.GitCredentials{Type: "token"}, "SSH shorthand URLs are not allowed; use https://"},
		{"git@github.com:o/r.git", sshKey, ""},
		{"ssh://git@github.com/o/r.git", sshKey, ""},
		{"SSH://git@github.com/o/r.git", sshKey, ""},
		{"ssh://git@github.com/o/r.git", nil, `URL scheme "ssh" is not allowed; only https:// and http:// are supported`},
		{"git://example.com/r.git", sshKey, `URL scheme "git" is not allowed; only https:// and http:// are supported`},
		{"HTTPS://example.com/r.git", nil, ""},
		{"http://example.com/r.git", nil, ""},
		{"example.com/r.git", nil, `URL scheme "" is not allowed; only https:// and http:// are supported`},
		{"https://example.com/%zz", nil, "invalid URL: "},
	}
	for _, c := range cases {
		err := ValidateGitURL(c.raw, c.creds)
		if c.wantErr == "" {
			if err != nil {
				t.Errorf("%q: want nil, got %v", c.raw, err)
			}
			continue
		}
		if err == nil || !strings.HasPrefix(err.Error(), c.wantErr) {
			t.Errorf("%q: want error starting %q, got %v", c.raw, c.wantErr, err)
			continue
		}
		if !errors.Is(err, ErrURLNotAllowed) {
			t.Errorf("%q: error %v must be ErrURLNotAllowed", c.raw, err)
		}
	}
}

// A nil Resolver falls back to the system resolver; an IP literal needs no
// lookup, so the fallback path runs without the network.
func TestValidateCloneURL_NilResolverUsesDefault(t *testing.T) {
	ctx := context.Background()
	if err := ValidateCloneURL(ctx, "https://8.8.8.8/r.git", nil, CloneURLPolicy{}); err != nil {
		t.Errorf("public IP literal with nil resolver: want nil, got %v", err)
	}
	err := ValidateCloneURL(ctx, "https://10.0.0.1/r.git", nil, CloneURLPolicy{})
	if err == nil || !strings.HasSuffix(err.Error(), "; "+allowlistNoExemption) {
		t.Errorf("internal IP literal with nil resolver: want the allowlist hint, got %v", err)
	}
}

// A URL with no host passes: there is nothing to resolve.
func TestValidateCloneURL_EmptyHostPasses(t *testing.T) {
	called := false
	r := func(context.Context, string) ([]net.IP, error) { called = true; return nil, nil }
	if err := ValidateCloneURL(context.Background(), "https:///r.git", nil, CloneURLPolicy{Resolver: r}); err != nil {
		t.Errorf("empty host: want nil, got %v", err)
	}
	if called {
		t.Error("empty host must not reach the resolver")
	}
}

// A shape refusal from ValidateGitURL is returned before any other check.
func TestValidateCloneURL_ShapeRefusalFirst(t *testing.T) {
	err := ValidateCloneURL(context.Background(), "git@h:o/r.git", nil,
		CloneURLPolicy{HostAllowlist: map[string]bool{"x": true}})
	if err == nil || err.Error() != "SSH shorthand URLs are not allowed; use https://" {
		t.Errorf("got %v", err)
	}
}

// SSH URLs (with a key) reach the resolver with the right host, and are not
// treated as plain http.
func TestValidateCloneURL_SSHHosts(t *testing.T) {
	for raw, wantHost := range map[string]string{
		"git@Git.Example:o/r.git":       "Git.Example",
		"git@git.example/o/r.git":       "git.example",
		"git@git.example":               "git.example",
		"ssh://git@git.example/o/r.git": "git.example",
	} {
		var got string
		err := ValidateCloneURL(context.Background(), raw, sshKey,
			CloneURLPolicy{Resolver: recordHost("8.8.8.8", &got)})
		if err != nil {
			t.Errorf("%q: want nil, got %v", raw, err)
		}
		if got != wantHost {
			t.Errorf("%q: resolver asked %q, want %q", raw, got, wantHost)
		}
	}
}

// The plain-http refusal comes before the allowlist check, and AllowPlainHTTP
// lifts it.
func TestValidateCloneURL_PlainHTTPOrder(t *testing.T) {
	ctx := context.Background()
	allow := map[string]bool{"git.corp": true}
	err := ValidateCloneURL(ctx, "http://other.example/r.git", nil,
		CloneURLPolicy{HostAllowlist: allow, Resolver: resolveTo("8.8.8.8")})
	want := "plain http:// git URLs are not allowed in this deployment; use https://, or set VULTURE_LOCAL_MODE=true for a trusted local host"
	if err == nil || err.Error() != want || !errors.Is(err, ErrURLNotAllowed) {
		t.Errorf("plain http: got %v", err)
	}
	err = ValidateCloneURL(ctx, "http://other.example/r.git", nil,
		CloneURLPolicy{AllowPlainHTTP: true, HostAllowlist: allow, Resolver: resolveTo("8.8.8.8")})
	if err == nil || err.Error() != `git host "other.example" is not in VULTURE_GIT_HOST_ALLOWLIST` {
		t.Errorf("allowlist after http allowed: got %v", err)
	}
	if err := ValidateCloneURL(ctx, "http://example.com/r.git", nil,
		CloneURLPolicy{AllowPlainHTTP: true, Resolver: resolveTo("8.8.8.8")}); err != nil {
		t.Errorf("http allowed: want nil, got %v", err)
	}
}

// The allowlist is matched case-insensitively, and a listed host is still
// checked against internal addresses.
func TestValidateCloneURL_AllowlistCase(t *testing.T) {
	ctx := context.Background()
	allow := map[string]bool{"git.corp": true}
	if err := ValidateCloneURL(ctx, "https://Git.Corp/r.git", nil,
		CloneURLPolicy{HostAllowlist: allow, Resolver: resolveTo("8.8.8.8")}); err != nil {
		t.Errorf("listed host in other case: want nil, got %v", err)
	}
	err := ValidateCloneURL(ctx, "https://git.corp/r.git", nil,
		CloneURLPolicy{HostAllowlist: allow, Resolver: resolveTo("10.1.2.3")})
	want := `egress blocked: host "git.corp" resolves to non-public IP 10.1.2.3; ` + allowlistNoExemption
	if err == nil || err.Error() != want {
		t.Errorf("listed internal host: got %v", err)
	}
	var be *netguard.BlockedError
	if !errors.As(err, &be) || !errors.Is(err, netguard.ErrHostRefused) {
		t.Errorf("listed internal host: error %v must stay a BlockedError and ErrHostRefused", err)
	}
}

// A host refusal that is not a block (a resolver failure) is returned as is,
// with no allowlist hint.
func TestValidateCloneURL_ResolverFailureUnchanged(t *testing.T) {
	boom := errors.New("boom")
	r := func(context.Context, string) ([]net.IP, error) { return nil, boom }
	err := ValidateCloneURL(context.Background(), "https://git.example/r.git", nil, CloneURLPolicy{Resolver: r})
	if err == nil || err.Error() != `resolve "git.example": boom` {
		t.Errorf("got %v", err)
	}
	if !errors.Is(err, boom) || !errors.Is(err, netguard.ErrHostRefused) {
		t.Errorf("error %v must wrap the resolver error and be ErrHostRefused", err)
	}
}
