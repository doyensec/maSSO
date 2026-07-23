package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"

	"golang.org/x/text/language"
	_ "modernc.org/sqlite"
)

// ConfigStore is implemented by backends that persist endpoint config.
// The instance argument scopes endpoint/OIDC config to a specific IdP instance:
// 0 for single mode and IdP A, 1+ for additional duo-mode instances. This keeps
// each instance's settings stored and retrieved separately.
type ConfigStore interface {
	SaveEndpointConfig(instance int, path string, cfg *EndpointConfig) error
	SaveOIDCConfig(instance int, cfg OIDCConfig) error
	SaveOIDCClientConfig(cfg OIDCClientConfig) error
	LoadOIDCClientConfig() (OIDCClientConfig, error)
	SaveOIDCClientConfigs(clients []OIDCClientConfig) error
	LoadOIDCClientConfigs() ([]OIDCClientConfig, error)
}

// SQLiteStore provides persistent storage for users and endpoint configs.
type SQLiteStore struct {
	db *sql.DB
}

var _ UserStore = (*SQLiteStore)(nil)
var _ ConfigStore = (*SQLiteStore)(nil)

func NewSQLiteStore(dbPath string) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("set WAL mode: %w", err)
	}

	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}

	return &SQLiteStore{db: db}, nil
}

func migrate(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS users (
			id                 TEXT PRIMARY KEY,
			username           TEXT UNIQUE NOT NULL,
			password           TEXT NOT NULL,
			first_name         TEXT DEFAULT '',
			last_name          TEXT DEFAULT '',
			email              TEXT DEFAULT '',
			email_verified     INTEGER DEFAULT 0,
			phone              TEXT DEFAULT '',
			phone_verified     INTEGER DEFAULT 0,
			preferred_language TEXT DEFAULT 'en',
			is_admin           INTEGER DEFAULT 0,
			extra_json         TEXT DEFAULT '{}'
		);

		CREATE TABLE IF NOT EXISTS endpoint_configs (
			instance         INTEGER NOT NULL DEFAULT 0,
			path             TEXT NOT NULL,
			mode             TEXT NOT NULL DEFAULT 'passthrough',
			mock_response    TEXT DEFAULT '',
			saml_config_json TEXT DEFAULT '',
			PRIMARY KEY (instance, path)
		);

		CREATE TABLE IF NOT EXISTS settings (
			key   TEXT PRIMARY KEY,
			value TEXT NOT NULL DEFAULT ''
		);
	`)
	if err != nil {
		return err
	}

	// Migrate existing databases.
	db.Exec(`ALTER TABLE users ADD COLUMN extra_json TEXT DEFAULT '{}'`)
	db.Exec(`ALTER TABLE endpoint_configs ADD COLUMN saml_config_json TEXT DEFAULT ''`)

	// Upgrade legacy endpoint_configs (path-only PK, no instance column) to the
	// instance-keyed schema. Existing rows belong to instance 0 (single mode / IdP A).
	if !columnExists(db, "endpoint_configs", "instance") {
		if _, err := db.Exec(`
			ALTER TABLE endpoint_configs RENAME TO endpoint_configs_legacy;
			CREATE TABLE endpoint_configs (
				instance         INTEGER NOT NULL DEFAULT 0,
				path             TEXT NOT NULL,
				mode             TEXT NOT NULL DEFAULT 'passthrough',
				mock_response    TEXT DEFAULT '',
				saml_config_json TEXT DEFAULT '',
				PRIMARY KEY (instance, path)
			);
			INSERT INTO endpoint_configs (instance, path, mode, mock_response, saml_config_json)
				SELECT 0, path, mode, mock_response, saml_config_json FROM endpoint_configs_legacy;
			DROP TABLE endpoint_configs_legacy;
		`); err != nil {
			return fmt.Errorf("upgrade endpoint_configs to instance-keyed schema: %w", err)
		}
	}
	return nil
}

// columnExists reports whether the given table has a column with the given name.
func columnExists(db *sql.DB, table, col string) bool {
	rows, err := db.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err == nil && name == col {
			return true
		}
	}
	return false
}

func (s *SQLiteStore) Close() error { return s.db.Close() }

// ---------------------------------------------------------------------------
// UserStore implementation
// ---------------------------------------------------------------------------

func (s *SQLiteStore) ExampleClientID() string { return ServiceUserID }

func (s *SQLiteStore) GetUserByID(id string) *User {
	return scanUserFrom(s.db.QueryRow(userSelectSQL+"WHERE id = ?", id))
}

func (s *SQLiteStore) GetUserByUsername(username string) *User {
	return scanUserFrom(s.db.QueryRow(userSelectSQL+"WHERE username = ?", username))
}

func (s *SQLiteStore) ListUsers() []*User {
	rows, err := s.db.Query(userSelectSQL + "ORDER BY id")
	if err != nil {
		return nil
	}
	defer rows.Close()

	var users []*User
	for rows.Next() {
		if u := scanUserFromRows(rows); u != nil {
			users = append(users, u)
		}
	}
	return users
}

func (s *SQLiteStore) AddUser(user *User) error {
	extraJSON := "{}"
	if len(user.Extra) > 0 {
		if b, err := json.Marshal(user.Extra); err == nil {
			extraJSON = string(b)
		}
	}
	_, err := s.db.Exec(
		`INSERT INTO users (id,username,password,first_name,last_name,email,email_verified,phone,phone_verified,preferred_language,is_admin,extra_json)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		user.ID, user.Username, user.Password, user.FirstName, user.LastName, user.Email,
		b2i(user.EmailVerified), user.Phone, b2i(user.PhoneVerified),
		user.PreferredLanguage.String(), b2i(user.IsAdmin), extraJSON,
	)
	if err != nil {
		return fmt.Errorf("user %q: %w", user.ID, err)
	}
	return nil
}

func (s *SQLiteStore) UpdateUser(user *User) error {
	extraJSON := "{}"
	if len(user.Extra) > 0 {
		if b, err := json.Marshal(user.Extra); err == nil {
			extraJSON = string(b)
		}
	}
	res, err := s.db.Exec(
		`UPDATE users SET username=?,password=?,first_name=?,last_name=?,email=?,email_verified=?,phone=?,phone_verified=?,preferred_language=?,is_admin=?,extra_json=? WHERE id=?`,
		user.Username, user.Password, user.FirstName, user.LastName, user.Email,
		b2i(user.EmailVerified), user.Phone, b2i(user.PhoneVerified),
		user.PreferredLanguage.String(), b2i(user.IsAdmin), extraJSON, user.ID,
	)
	if err != nil {
		return fmt.Errorf("update user: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("user %q not found", user.ID)
	}
	return nil
}

func (s *SQLiteStore) DeleteUser(id string) error {
	res, err := s.db.Exec(`DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete user: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("user %q not found", id)
	}
	return nil
}

func (s *SQLiteStore) UserCount() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// ---------------------------------------------------------------------------
// Endpoint config persistence
// ---------------------------------------------------------------------------

func (s *SQLiteStore) SaveEndpointConfig(instance int, path string, cfg *EndpointConfig) error {
	samlJSON := ""
	if cfg.SAMLConfig != nil {
		if b, err := json.Marshal(cfg.SAMLConfig); err == nil {
			samlJSON = string(b)
		}
	}
	_, err := s.db.Exec(
		`INSERT INTO endpoint_configs (instance,path,mode,mock_response,saml_config_json) VALUES (?,?,?,?,?)
		 ON CONFLICT(instance,path) DO UPDATE SET mode=excluded.mode, mock_response=excluded.mock_response, saml_config_json=excluded.saml_config_json`,
		instance, path, cfg.Mode, cfg.MockResponse, samlJSON,
	)
	return err
}

func (s *SQLiteStore) LoadEndpointConfigs(instance int) (map[string]*EndpointConfig, error) {
	rows, err := s.db.Query(`SELECT path, mode, mock_response, saml_config_json FROM endpoint_configs WHERE instance = ?`, instance)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	configs := make(map[string]*EndpointConfig)
	for rows.Next() {
		var path, mode, mock, samlJSON string
		if err := rows.Scan(&path, &mode, &mock, &samlJSON); err == nil {
			ec := &EndpointConfig{Mode: mode, MockResponse: mock}
			if samlJSON != "" && samlJSON != "{}" {
				var sc SAMLConfig
				if json.Unmarshal([]byte(samlJSON), &sc) == nil {
					ec.SAMLConfig = &sc
				}
			}
			configs[path] = ec
		}
	}
	return configs, nil
}

// ---------------------------------------------------------------------------
// OIDC config persistence
// ---------------------------------------------------------------------------

// oidcConfigKey returns the settings key for an instance's OIDC config. Instance 0
// keeps the legacy 'oidc_config' key so existing single-mode databases load
// unchanged; additional instances use 'oidc_config:N'.
func oidcConfigKey(instance int) string {
	if instance == 0 {
		return "oidc_config"
	}
	return fmt.Sprintf("oidc_config:%d", instance)
}

func (s *SQLiteStore) LoadOIDCConfig(instance int) (OIDCConfig, error) {
	cfg := DefaultOIDCConfig()
	var val string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, oidcConfigKey(instance)).Scan(&val)
	if err != nil {
		return cfg, nil // not yet stored - return defaults
	}
	json.Unmarshal([]byte(val), &cfg)
	return cfg, nil
}

func (s *SQLiteStore) SaveOIDCConfig(instance int, cfg OIDCConfig) error {
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO settings (key, value) VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		oidcConfigKey(instance), string(b),
	)
	return err
}

func (s *SQLiteStore) LoadOIDCClientConfig() (OIDCClientConfig, error) {
	list, err := s.LoadOIDCClientConfigs()
	if err != nil {
		return DefaultOIDCClientConfig(), err
	}
	if len(list) == 0 {
		return DefaultOIDCClientConfig(), nil
	}
	return list[0], nil
}

// LoadOIDCClientConfigs returns persisted web clients, newest format first, then
// one-time migration from oidc_client_config, then a single default.
func (s *SQLiteStore) LoadOIDCClientConfigs() ([]OIDCClientConfig, error) {
	var val string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = 'oidc_web_clients'`).Scan(&val)
	if err == nil && val != "" {
		var list []OIDCClientConfig
		if json.Unmarshal([]byte(val), &list) == nil && len(list) > 0 {
			return list, nil
		}
	}
	err2 := s.db.QueryRow(`SELECT value FROM settings WHERE key = 'oidc_client_config'`).Scan(&val)
	if err2 == nil && val != "" {
		var one OIDCClientConfig
		if json.Unmarshal([]byte(val), &one) == nil {
			// one-time: mirror into new key on next full save
			return []OIDCClientConfig{one}, nil
		}
	}
	return []OIDCClientConfig{DefaultOIDCClientConfig()}, nil
}

func (s *SQLiteStore) SaveOIDCClientConfig(cfg OIDCClientConfig) error {
	list, err := s.LoadOIDCClientConfigs()
	if err != nil {
		return err
	}
	if len(list) == 0 {
		list = []OIDCClientConfig{DefaultOIDCClientConfig()}
	}
	list[0] = cfg
	return s.SaveOIDCClientConfigs(list)
}

func (s *SQLiteStore) SaveOIDCClientConfigs(clients []OIDCClientConfig) error {
	b, err := json.Marshal(clients)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO settings (key, value) VALUES ('oidc_web_clients', ?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		string(b),
	)
	return err
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const userSelectSQL = `SELECT id,username,password,first_name,last_name,email,email_verified,phone,phone_verified,preferred_language,is_admin,extra_json FROM users `

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func populateExtra(u *User, extraJSON string) {
	if extraJSON != "" && extraJSON != "{}" {
		var m map[string]interface{}
		if json.Unmarshal([]byte(extraJSON), &m) == nil && len(m) > 0 {
			u.Extra = m
		}
	}
}

func scanUserFrom(row *sql.Row) *User {
	var u User
	var ev, pv, adm int
	var lang, extraJSON string
	if row.Scan(&u.ID, &u.Username, &u.Password, &u.FirstName, &u.LastName,
		&u.Email, &ev, &u.Phone, &pv, &lang, &adm, &extraJSON) != nil {
		return nil
	}
	u.EmailVerified = ev != 0
	u.PhoneVerified = pv != 0
	u.IsAdmin = adm != 0
	u.PreferredLanguage, _ = language.Parse(lang)
	populateExtra(&u, extraJSON)
	return &u
}

func scanUserFromRows(rows *sql.Rows) *User {
	var u User
	var ev, pv, adm int
	var lang, extraJSON string
	if rows.Scan(&u.ID, &u.Username, &u.Password, &u.FirstName, &u.LastName,
		&u.Email, &ev, &u.Phone, &pv, &lang, &adm, &extraJSON) != nil {
		return nil
	}
	u.EmailVerified = ev != 0
	u.PhoneVerified = pv != 0
	u.IsAdmin = adm != 0
	u.PreferredLanguage, _ = language.Parse(lang)
	populateExtra(&u, extraJSON)
	return &u
}
