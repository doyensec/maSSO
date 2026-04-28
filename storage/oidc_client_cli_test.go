package storage

import (
	"os"
	"testing"
	"time"
)

func TestMaybeFixRedirectURIFlag(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		in    string
		want  string
		stat  statFunc
		wants string
	}{
		{"asterisk", "*", "*", nil, ""},
		{"https with glob", "https://app.example.com/cb/*", "https://app.example.com/cb/*", nil, ""},
		{"regex", "re:https://app\\.com/.*", "re:https://app\\.com/.*", nil, ""},
		{
			"shell glob to file", "crypto.key", "*",
			func(name string) (os.FileInfo, error) {
				if name == "crypto.key" {
					return mockFileInfo{}, nil
				}
				return nil, os.ErrNotExist
			},
			"local file",
		},
		{"no stat for plain", "mycallback", "mycallback", func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stat := tc.stat
			if stat == nil {
				stat = os.Stat
			}
			got, warn := maybeFixRedirectURIFlagWithStat(tc.in, stat)
			if got != tc.want {
				t.Fatalf("out: got %q want %q", got, tc.want)
			}
			if tc.wants == "" && warn != "" {
				t.Fatalf("unexpected warn: %s", warn)
			}
			if tc.wants != "" && warn == "" {
				t.Fatalf("expected warn containing %q", tc.wants)
			}
		})
	}
}

type mockFileInfo struct{}

func (mockFileInfo) Name() string       { return "crypto.key" }
func (mockFileInfo) Size() int64        { return 1 }
func (mockFileInfo) Mode() os.FileMode  { return 0o644 }
func (mockFileInfo) ModTime() time.Time { return time.Time{} }
func (mockFileInfo) IsDir() bool        { return false }
func (mockFileInfo) Sys() any           { return nil }

func TestOIDCClientCLIApply(t *testing.T) {
	t.Parallel()
	base := DefaultOIDCClientConfig()
	base.RedirectURIs = []string{"https://old.example/cb"}

	cli := OIDCClientCLI{
		SetRedirect:     true,
		RedirectURI:     "https://sp.test/callback",
		SetClientID:     true,
		ClientID:        "acme",
		SetClientSecret: true,
		ClientSecret:    "s3cret",
	}
	out, w := cli.Apply(base)
	if len(w) > 0 {
		t.Fatalf("warns: %v", w)
	}
	if out.ClientID != "acme" || out.ClientSecret != "s3cret" {
		t.Fatalf("credentials: %#v", out)
	}
	if len(out.RedirectURIs) != 1 || out.RedirectURIs[0] != "https://sp.test/callback" {
		t.Fatalf("redirect: %#v", out.RedirectURIs)
	}
	if !cli.ShouldPersistOIDCClient() {
		t.Fatal("ShouldPersistOIDCClient should be true")
	}

	// No CLI: unchanged redirect
	cli2 := OIDCClientCLI{SetClientID: true, ClientID: "x"}
	out2, _ := cli2.Apply(base)
	if len(out2.RedirectURIs) != 1 || out2.RedirectURIs[0] != "https://old.example/cb" {
		t.Fatalf("redirect should come from base: %#v", out2.RedirectURIs)
	}
}

func TestOIDCClientCLIAnyRedirect(t *testing.T) {
	t.Parallel()
	base := DefaultOIDCClientConfig()
	cli := OIDCClientCLI{SetAnyRedirect: true, AnyRedirect: true}
	out, _ := cli.Apply(base)
	if len(out.RedirectURIs) != 1 || out.RedirectURIs[0] != "*" {
		t.Fatalf("got %#v", out.RedirectURIs)
	}
}

func TestRenewRefreshTokenUsesConfigLifetime(t *testing.T) {
	s := &Storage{
		refreshTokens: make(map[string]*RefreshToken),
		tokens:        make(map[string]*Token),
		oidcConfig:    OIDCConfig{RefreshTokenLifetime: 4000},
	}
	old := "old-rt"
	newR := "new-rt"
	newA := "new-access"
	s.refreshTokens[old] = &RefreshToken{
		ID:            old,
		Token:         old,
		Expiration:    time.Now().Add(time.Hour),
		AccessToken:   "acc1",
		ApplicationID: "web",
		UserID:        "u1",
	}
	s.tokens["acc1"] = &Token{ID: "acc1"}

	if err := s.renewRefreshToken(old, newR, newA); err != nil {
		t.Fatal(err)
	}
	rt, ok := s.refreshTokens[newR]
	if !ok {
		t.Fatal("new refresh token missing")
	}
	if time.Until(rt.Expiration) < time.Duration(3500)*time.Second {
		t.Fatalf("expected ~4000s lifetime, got %v", time.Until(rt.Expiration))
	}
}
