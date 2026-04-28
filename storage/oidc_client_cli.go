package storage

import (
	"fmt"
	"os"
	"strings"
)

// OIDCClientCLI represents OIDC Relying Party / client settings passed on the
// command line. Set* fields must be true only when the corresponding flag was
// present on the command line (e.g. via flag.Visit in the main package).
type OIDCClientCLI struct {
	ClientID     string
	ClientSecret string
	RedirectURI  string
	AnyRedirect  bool

	SetClientID, SetClientSecret, SetRedirect, SetAnyRedirect bool
}

// statFunc allows tests to stub filesystem checks.
type statFunc = func(name string) (os.FileInfo, error)

// MaybeFixRedirectURIFlag detects common mistakes where the shell expanded `*`
// to the first filename in the current directory (e.g. crypto.key). In that
// case it returns a single glob "*" and a warning. Pass-through is returned
// for normal http(s) URLs, re: regex prefixes, and explicit * / glob patterns.
func MaybeFixRedirectURIFlag(raw string) (out string, warn string) {
	return maybeFixRedirectURIFlagWithStat(raw, os.Stat)
}

func maybeFixRedirectURIFlagWithStat(raw string, stat statFunc) (out string, warn string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return raw, ""
	}
	// Common pentest / wildcard callbacks (quote '*' in shell to avoid file expansion)
	if raw == "*" {
		return "*", ""
	}
	if strings.Contains(raw, "://") || strings.HasPrefix(raw, "re:") {
		return raw, ""
	}
	// Glob or regex-style without scheme (e.g. "https://localhost:3000/*" is caught above)
	if strings.ContainsAny(raw, "*?") {
		return raw, ""
	}
	// A single token with no metacharacters: often shell globbed to the first file in CWD
	if fi, err := stat(raw); err == nil && !fi.IsDir() {
		return "*", fmt.Sprintf(
			"redirect value %q matches a local file (shell may have expanded * to it); using %q. "+
				"Use --any-redirect or quote: --redirect-uri='*' or a regex re:...",
			raw, "*",
		)
	}
	return raw, ""
}

// Apply merges command-line options into a loaded/persisted OIDCClientConfig.
// It returns the merged config and optional warning strings (e.g. shell glob fix).
// If no Set* fields are true, base is returned unchanged (same slice refs as base).
func (c OIDCClientCLI) Apply(base OIDCClientConfig) (OIDCClientConfig, []string) {
	var warns []string
	out := base
	// copy slice to avoid mutating the loaded config struct unexpectedly
	if base.RedirectURIs != nil {
		out.RedirectURIs = append([]string(nil), base.RedirectURIs...)
	}

	switch {
	case c.SetAnyRedirect && c.AnyRedirect:
		out.RedirectURIs = []string{"*"}
	case c.SetRedirect:
		r := strings.TrimSpace(c.RedirectURI)
		fixed, w := MaybeFixRedirectURIFlag(r)
		if w != "" {
			warns = append(warns, w)
		}
		out.RedirectURIs = []string{fixed}
	}

	if c.SetClientID {
		out.ClientID = strings.TrimSpace(c.ClientID)
	}
	if c.SetClientSecret {
		out.ClientSecret = c.ClientSecret
	}
	return out, warns
}

// ShouldPersistOIDCClient returns true if any client-related CLI options were
// set and the merged result should be written to persistent storage.
func (c OIDCClientCLI) ShouldPersistOIDCClient() bool {
	return c.SetClientID || c.SetClientSecret || c.SetRedirect || c.SetAnyRedirect
}
