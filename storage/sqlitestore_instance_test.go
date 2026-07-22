package storage

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

// TestEndpointConfigPerInstance verifies endpoint configs are stored and
// retrieved separately per instance and never clobber each other.
func TestEndpointConfigPerInstance(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSQLiteStore(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()

	if err := s.SaveEndpointConfig(0, "/oauth/token", &EndpointConfig{Mode: "mock", MockResponse: `{"a":1}`}); err != nil {
		t.Fatalf("save inst0: %v", err)
	}
	if err := s.SaveEndpointConfig(1, "/oauth/token", &EndpointConfig{Mode: "intercept"}); err != nil {
		t.Fatalf("save inst1: %v", err)
	}

	c0, _ := s.LoadEndpointConfigs(0)
	c1, _ := s.LoadEndpointConfigs(1)
	if got := c0["/oauth/token"].Mode; got != "mock" {
		t.Errorf("instance 0 mode = %q, want mock (instance 1 must not clobber it)", got)
	}
	if got := c1["/oauth/token"].Mode; got != "intercept" {
		t.Errorf("instance 1 mode = %q, want intercept", got)
	}
}

// TestOIDCConfigPerInstance verifies OIDC config is scoped per instance.
func TestOIDCConfigPerInstance(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSQLiteStore(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()

	a := DefaultOIDCConfig()
	a.AccessTokenLifetime = 111
	b := DefaultOIDCConfig()
	b.AccessTokenLifetime = 222
	if err := s.SaveOIDCConfig(0, a); err != nil {
		t.Fatalf("save 0: %v", err)
	}
	if err := s.SaveOIDCConfig(1, b); err != nil {
		t.Fatalf("save 1: %v", err)
	}

	g0, _ := s.LoadOIDCConfig(0)
	g1, _ := s.LoadOIDCConfig(1)
	if g0.AccessTokenLifetime != 111 {
		t.Errorf("instance 0 access lifetime = %d, want 111", g0.AccessTokenLifetime)
	}
	if g1.AccessTokenLifetime != 222 {
		t.Errorf("instance 1 access lifetime = %d, want 222", g1.AccessTokenLifetime)
	}
}

// TestLegacyEndpointConfigMigration verifies a pre-existing database using the
// old path-only-PK endpoint_configs schema is upgraded to the instance-keyed
// schema, with legacy rows assigned to instance 0.
func TestLegacyEndpointConfigMigration(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")

	// Build a database with the OLD schema (path PRIMARY KEY, no instance column)
	// and seed a row, exactly as an older maSSO build would have left it.
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	_, err = raw.Exec(`
		CREATE TABLE endpoint_configs (
			path             TEXT PRIMARY KEY,
			mode             TEXT NOT NULL DEFAULT 'passthrough',
			mock_response    TEXT DEFAULT '',
			saml_config_json TEXT DEFAULT ''
		);
		INSERT INTO endpoint_configs (path, mode, mock_response) VALUES ('/oauth/token', 'mock', '{"legacy":true}');
	`)
	if err != nil {
		t.Fatalf("seed legacy: %v", err)
	}
	raw.Close()

	// Opening via NewSQLiteStore must run the migration without error.
	s, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("migrate open: %v", err)
	}
	defer s.Close()

	if !columnExists(s.db, "endpoint_configs", "instance") {
		t.Fatal("instance column not added by migration")
	}
	c0, _ := s.LoadEndpointConfigs(0)
	ec, ok := c0["/oauth/token"]
	if !ok {
		t.Fatal("legacy row not migrated to instance 0")
	}
	if ec.Mode != "mock" || ec.MockResponse != `{"legacy":true}` {
		t.Errorf("legacy row content lost: mode=%q mock=%q", ec.Mode, ec.MockResponse)
	}
	// Instance 1 must be empty (legacy data belongs only to instance 0).
	if c1, _ := s.LoadEndpointConfigs(1); len(c1) != 0 {
		t.Errorf("instance 1 should be empty after migration, got %d rows", len(c1))
	}
}
