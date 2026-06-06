package main

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"html/template"
	"log"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/httprate"
	"github.com/google/uuid"
	"golang.org/x/text/language"

	"masso/dashboard"
	"masso/interceptor"
	"masso/oidcmeta"
	massoSCIM "masso/scim"
	"masso/storage"

	"github.com/zitadel/oidc/v3/pkg/op"
)

var loginTemplate = template.Must(template.New("login").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Sign In - maSSO</title>
    <link rel="icon" type="image/png" href="/masso-logo.png">
    <link rel="apple-touch-icon" href="/masso-logo.png">
    <style>
        *{box-sizing:border-box;margin:0;padding:0}
        body{font-family:system-ui,-apple-system,sans-serif;background:#0d0b08;color:#fcf3e2;display:flex;justify-content:center;align-items:center;min-height:100vh}
        .card{background:#1a1710;padding:48px 40px;border-radius:16px;width:400px;box-shadow:0 20px 60px rgba(0,0,0,.6);border:1px solid #35302a}
        .logo{text-align:center;margin-bottom:10px}
        .logo img{display:block;max-width:220px;width:100%;height:auto;margin:0 auto}
        .sub{text-align:center;color:#a39a8b;font-size:13px;margin-bottom:32px}
        label{display:block;font-size:13px;color:#a39a8b;margin-bottom:6px;margin-top:16px}
        input[type=text],input[type=password]{width:100%;padding:12px 14px;background:#242019;border:1px solid #35302a;color:#fcf3e2;border-radius:8px;font-size:15px;outline:none;transition:border .2s}
        input:focus{border-color:#fe9832}
        button[type=submit]{width:100%;padding:14px;margin-top:28px;background:#fe9832;color:#0d0b08;border:none;border-radius:8px;font-size:16px;font-weight:700;cursor:pointer;transition:opacity .2s}
        button[type=submit]:hover{opacity:.85}
        .error{background:#e0525220;color:#e05252;padding:10px 14px;border-radius:8px;text-align:center;margin-bottom:16px;font-size:14px}
        .acct-pick{margin-top:20px;position:relative}
        .acct-pick-toggle{width:100%;padding:10px;margin:0;background:#242019;color:#a39a8b;border:1px solid #35302a;border-radius:8px;font-size:13px;font-weight:600;cursor:pointer;transition:border .2s,color .2s}
        .acct-pick-toggle:hover{border-color:#fe9832;color:#fcf3e2}
        .acct-pick-list{position:absolute;left:0;right:0;top:100%;margin-top:6px;background:#242019;border:1px solid #35302a;border-radius:8px;overflow:hidden;z-index:10;max-height:220px;overflow-y:auto;box-shadow:0 12px 32px rgba(0,0,0,.45)}
        .acct-pick-item{display:block;width:100%;padding:10px 14px;margin:0;background:transparent;color:#fcf3e2;border:none;border-bottom:1px solid #35302a;border-radius:0;font-size:14px;font-weight:400;text-align:left;cursor:pointer}
        .acct-pick-item:last-child{border-bottom:none}
        .acct-pick-item:hover{background:#35302a}
    </style>
</head>
<body>
    <div class="card">
        <div class="logo"><img src="/masso-logo.png" alt="maSSO" width="220" /></div>
        <div class="sub">{{.Protocol}} IdP - Sign in to continue</div>
        {{if .Error}}<div class="error">{{.Error}}</div>{{end}}
        <form method="POST" action="/login/username">
            <input type="hidden" name="authRequestID" value="{{.ID}}">
            <label>Username</label>
            <input type="text" name="username" placeholder="testing@example.com" autofocus required>
            <label>Password</label>
            <input type="password" name="password" placeholder="••••••••" required>
            <button type="submit">Sign In</button>
        </form>
        {{if .Users}}
        <div class="acct-pick">
            <button type="button" class="acct-pick-toggle" id="acct-pick-btn">Pick test account</button>
            <div class="acct-pick-list" id="acct-pick-list" hidden>
                {{range .Users}}
                <button type="button" class="acct-pick-item" data-user="{{.Username}}" data-pass="{{.Password}}">{{.Label}}</button>
                {{end}}
            </div>
        </div>
        <script>
        (function(){
            var btn=document.getElementById('acct-pick-btn'),list=document.getElementById('acct-pick-list');
            if(!btn||!list)return;
            var userInp=document.querySelector('input[name="username"]'),passInp=document.querySelector('input[name="password"]');
            btn.addEventListener('click',function(e){e.stopPropagation();list.hidden=!list.hidden;});
            list.querySelectorAll('.acct-pick-item').forEach(function(el){
                el.addEventListener('click',function(){
                    userInp.value=el.dataset.user||'';
                    passInp.value=el.dataset.pass||'';
                    list.hidden=true;
                    userInp.focus();
                });
            });
            document.addEventListener('click',function(){list.hidden=true;});
            list.addEventListener('click',function(e){e.stopPropagation();});
        })();
        </script>
        {{end}}
    </div>
</body>
</html>`))

type loginPageUser struct {
	Username string
	Password string
	Label    string
}

type loginPageData struct {
	ID       string
	Error    string
	Protocol string
	Users    []loginPageUser
}

func renderLogin(w http.ResponseWriter, users storage.UserStore, id, errMsg, protocol string) {
	data := loginPageData{ID: id, Error: errMsg, Protocol: protocol}
	for _, u := range users.ListUsers() {
		label := u.Username
		if u.FirstName != "" || u.LastName != "" {
			label = strings.TrimSpace(u.Username + " — " + strings.TrimSpace(u.FirstName+" "+u.LastName))
		}
		data.Users = append(data.Users, loginPageUser{
			Username: u.Username,
			Password: u.Password,
			Label:    label,
		})
	}
	loginTemplate.Execute(w, data)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: masso <oidc|saml> [flags]")
		fmt.Fprintln(os.Stderr, "  oidc   Start as OIDC Identity Provider")
		fmt.Fprintln(os.Stderr, "  saml   Start as SAML Identity Provider")
		os.Exit(1)
	}

	mode := os.Args[1]
	os.Args = append(os.Args[:1], os.Args[2:]...)

	switch mode {
	case "oidc":
		runOIDC()
	case "saml":
		runSAML()
	default:
		fmt.Fprintf(os.Stderr, "Unknown mode %q - use 'oidc' or 'saml'\n", mode)
		os.Exit(1)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared bootstrap
// ─────────────────────────────────────────────────────────────────────────────

type sharedState struct {
	port         string
	dashPort     string
	dashHost     string
	dbPath       string
	issuer       string
	issuerSource string // "cloudflared", "flag", or "default"
	logger       *slog.Logger
	sqliteStore  *storage.SQLiteStore
	engine       *interceptor.Engine
	dash         *dashboard.Dashboard
	router       chi.Router
	dashRouter   chi.Router
	scimClient   *massoSCIM.Client
	cfTunnelCmd  *exec.Cmd
}

func bootstrap(fs *flag.FlagSet, mode string) *sharedState {
	portFlag := fs.String("port", "8081", "Port to listen on (IdP endpoints)")
	dashPortFlag := fs.String("dash-port", "8082", "Port for the attacker dashboard (keep local)")
	dashHostFlag := fs.String("dash-host", "127.0.0.1", "Host to bind the dashboard on (use 0.0.0.0 inside Docker)")
	issuerFlag := fs.String("issuer", "", "Public issuer URL (e.g. https://abc.ngrok-free.app/). Defaults to http://localhost:<port>/")
	dbPath := fs.String("db", "data.db", "SQLite database path")

	cfEnabled := fs.Bool("cloudflared", false, "Tunnel IdP port through cloudflared (trycloudflare.com) and use its URL as issuer")

	scimURL := fs.String("scim-url", "", "Target SP SCIM base URL (enables SCIM client mode)")
	scimToken := fs.String("scim-token", "", "Bearer token for SCIM API (issued by SP)")
	scimTokenType := fs.String("scim-token-type", "Bearer", "Auth scheme: Bearer, Basic, or custom header name")
	scimTLSSkip := fs.Bool("scim-tls-skip-verify", false, "Skip TLS cert verification for SCIM requests")
	fs.Parse(os.Args[1:])

	issuer := *issuerFlag

	var cfCmd *exec.Cmd
	if *cfEnabled {
		slog.Info("Establishing Cloudflare Tunnel (quick tunnel)...")
		// We use stderr because cloudflared prints logs there
		cmd := exec.Command("cloudflared", "tunnel", "--url", "http://localhost:"+*portFlag)
		stderr, err := cmd.StderrPipe()
		if err != nil {
			log.Fatalf("Fatal: Failed to create stderr pipe for cloudflared: %v", err)
		}

		if err := cmd.Start(); err != nil {
			log.Fatalf("Fatal: Failed to start cloudflared: %v. Is it installed?", err)
		}

		// Parse output for the trycloudflare.com URL
		// Example: |  https://name-name-name-name.trycloudflare.com
		urlRegex := regexp.MustCompile(`https://[a-zA-Z0-9-]+\.trycloudflare\.com`)
		foundURL := make(chan string)

		go func() {
			scanner := bufio.NewScanner(stderr)
			for scanner.Scan() {
				line := scanner.Text()
				if match := urlRegex.FindString(line); match != "" {
					foundURL <- match
					return
				}
			}
		}()

		select {
		case u := <-foundURL:
			issuer = u
			cfCmd = cmd
			slog.Info("Cloudflare Tunnel established", "url", issuer)
		case <-time.After(20 * time.Second):
			cmd.Process.Kill()
			log.Fatalf("Fatal: Timed out waiting for Cloudflare Tunnel URL. Check your internet connection or cloudflared logs.")
		}
	}

	issuerSource := "default"
	if cfCmd != nil {
		issuerSource = "cloudflared"
	} else if *issuerFlag != "" {
		issuerSource = "flag"
	}

	if issuer == "" {
		issuer = fmt.Sprintf("http://localhost:%s/", *portFlag)
	}
	if !strings.HasSuffix(issuer, "/") {
		issuer += "/"
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		AddSource: true, Level: slog.LevelDebug,
	}))

	sqliteStore, err := storage.NewSQLiteStore(*dbPath)
	if err != nil {
		log.Fatalf("Failed to init database: %v", err)
	}

	if count, _ := sqliteStore.UserCount(); count == 0 {
		sqliteStore.AddUser(&storage.User{
			ID: "id1", Username: "testing@example.com", Password: "verysecure",
			FirstName: "Test", LastName: "User", Email: "testing@example.com",
			EmailVerified: true, PreferredLanguage: language.German, IsAdmin: true,
		})
		sqliteStore.AddUser(&storage.User{
			ID: "id2", Username: "demo@example.com", Password: "verysecure",
			FirstName: "Demo", LastName: "User", Email: "demo@example.com",
			EmailVerified: true, PreferredLanguage: language.German,
		})
		logger.Info("Seeded default users into database", "path", *dbPath)
	}

	eng := interceptor.NewEngine(logger, mode)

	if saved, loadErr := sqliteStore.LoadEndpointConfigs(); loadErr == nil {
		eng.Mu.Lock()
		for path, cfg := range saved {
			if ec, ok := eng.Endpoints[path]; ok {
				ec.Mode = cfg.Mode
				ec.MockResponse = cfg.MockResponse
				ec.SAMLConfig = cfg.SAMLConfig
			}
		}
		eng.Mu.Unlock()
		logger.Info("Loaded persisted endpoint configs", "count", len(saved))
	}

	var sc *massoSCIM.Client
	if *scimURL != "" {
		sc = massoSCIM.NewClient(massoSCIM.Config{
			BaseURL:       *scimURL,
			Token:         *scimToken,
			TokenType:     *scimTokenType,
			TLSSkipVerify: *scimTLSSkip,
		}, eng, logger)
		logger.Info("SCIM client enabled", "base_url", *scimURL)
	}

	dash := dashboard.NewDashboard(eng, sqliteStore, sqliteStore, logger, sc, issuer, issuerSource)

	router := chi.NewRouter()
	router.Use(eng.Middleware)
	// Do not register routes here: each mode (OIDC / SAML) may add middleware
	// with Use() and chi requires all Use() before any routes.

	dashRouter := chi.NewRouter()
	dashRouter.Mount("/dashboard", dash.Router)

	st := &sharedState{
		port: *portFlag, dashPort: *dashPortFlag, dashHost: *dashHostFlag, dbPath: *dbPath, issuer: issuer,
		issuerSource: issuerSource,
		logger: logger, sqliteStore: sqliteStore,
		engine: eng, dash: dash, router: router, dashRouter: dashRouter,
		scimClient: sc,
		cfTunnelCmd: cfCmd,
	}

	if sc != nil {
		go func() {
			time.Sleep(1 * time.Second)
			n, err := sc.ImportUsers(sqliteStore)
			if err != nil {
				logger.Warn("SCIM auto-import failed", "error", err)
			} else if n > 0 {
				logger.Info("SCIM auto-import complete", "users", n)
			}
		}()
	}

	return st
}

func (s *sharedState) serve(banner string) {
	fmt.Println()
	fmt.Println(banner)
	fmt.Println()

	go func() {
		dashAddr := s.dashHost + ":" + s.dashPort
		s.logger.Info("Dashboard listening (local only)", "addr", dashAddr)
		dashServer := &http.Server{Addr: dashAddr, Handler: s.dashRouter}
		if err := dashServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			s.logger.Error("Dashboard server terminated", "error", err)
		}
	}()

	server := &http.Server{Addr: ":" + s.port, Handler: s.router}
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		s.logger.Error("Server terminated", "error", err)
		os.Exit(1)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Crypto key / cert helpers
// ─────────────────────────────────────────────────────────────────────────────

// dataDir returns the data directory (next to the database) for storing generated keys.
func dataDir(dbPath string) string {
	return filepath.Dir(dbPath)
}

// ensureSAMLNodeSessionSecret returns a stable secret for express-session in the Node SAML engine.
// Persisted next to the DB so container restarts do not invalidate in-flight SAML flows.
func ensureSAMLNodeSessionSecret(dbPath string) (string, error) {
	secPath := filepath.Join(dataDir(dbPath), "saml-node-session-secret.txt")
	if b, err := os.ReadFile(secPath); err == nil {
		s := strings.TrimSpace(string(b))
		if len(s) >= 32 {
			return s, nil
		}
	}
	sec := randomHex(32)
	if err := os.MkdirAll(dataDir(dbPath), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(secPath, []byte(sec+"\n"), 0o600); err != nil {
		return "", err
	}
	return sec, nil
}

// ensureCryptoKey loads or generates a 32-byte AES key used by zitadel/oidc
// for encrypting session cookies. Stored as hex in <datadir>/crypto.key.
func ensureCryptoKey(dbPath string) ([32]byte, error) {
	keyFile := filepath.Join(dataDir(dbPath), "crypto.key")
	var key [32]byte

	if data, err := os.ReadFile(keyFile); err == nil {
		decoded, decErr := hex.DecodeString(strings.TrimSpace(string(data)))
		if decErr == nil && len(decoded) == 32 {
			copy(key[:], decoded)
			return key, nil
		}
	}

	if _, err := rand.Read(key[:]); err != nil {
		return key, fmt.Errorf("generate crypto key: %w", err)
	}

	if err := os.MkdirAll(dataDir(dbPath), 0o755); err != nil {
		return key, fmt.Errorf("create data dir: %w", err)
	}
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(key[:])+"\n"), 0o600); err != nil {
		return key, fmt.Errorf("write crypto key: %w", err)
	}

	return key, nil
}

// ensureSAMLCerts checks for SAML IdP cert/key in the engine directory.
// If missing, generates a fresh 2048-bit RSA key and self-signed X.509 cert.
// Returns the paths to the cert and key files.
func ensureSAMLCerts(engineDir string) (certPath, keyPath string, err error) {
	certPath = filepath.Join(engineDir, "idp-public-cert.pem")
	keyPath = filepath.Join(engineDir, "idp-private-key.pem")

	certExists := fileExists(certPath)
	keyExists := fileExists(keyPath)
	if certExists && keyExists {
		return certPath, keyPath, nil
	}

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", fmt.Errorf("generate RSA key: %w", err)
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "MASSO SAML IdP", Organization: []string{"MASSO"}},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privKey.PublicKey, privKey)
	if err != nil {
		return "", "", fmt.Errorf("create certificate: %w", err)
	}

	if err := os.MkdirAll(engineDir, 0o755); err != nil {
		return "", "", fmt.Errorf("create engine dir: %w", err)
	}

	certFile, err := os.OpenFile(certPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return "", "", err
	}
	if err := pem.Encode(certFile, &pem.Block{Type: "CERTIFICATE", Bytes: certDER}); err != nil {
		certFile.Close()
		return "", "", fmt.Errorf("write cert PEM: %w", err)
	}
	certFile.Close()

	keyFile, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", "", err
	}
	if err := pem.Encode(keyFile, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privKey)}); err != nil {
		keyFile.Close()
		return "", "", fmt.Errorf("write key PEM: %w", err)
	}
	keyFile.Close()

	return certPath, keyPath, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// ─────────────────────────────────────────────────────────────────────────────
// OIDC mode
// ─────────────────────────────────────────────────────────────────────────────

func runOIDC() {
	fs := flag.NewFlagSet("oidc", flag.ExitOnError)
	redirectURI := fs.String("redirect-uri", "http://localhost:9999/callback",
		"Registered redirect URI for the web client. Use * or doublestar globs, or re: for regex. Quote * in the shell: '*'. See also -any-redirect.")
	anyRedirect := fs.Bool("any-redirect", false,
		"Register redirect as '*' (any URL) without shell globbing. Overrides -redirect-uri when set.")
	clientID := fs.String("client-id", "web", "OIDC Client ID")
	clientSecret := fs.String("client-secret", "secret", "OIDC Client Secret")

	s := bootstrap(fs, "oidc")
	defer s.sqliteStore.Close()

	// Determine which flags were explicitly provided by the user.
	explicitFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { explicitFlags[f.Name] = true })

	// Load persisted client list (falls back to one default if not yet stored).
	allClientCfgs, _ := s.sqliteStore.LoadOIDCClientConfigs()
	if len(allClientCfgs) == 0 {
		allClientCfgs = []storage.OIDCClientConfig{storage.DefaultOIDCClientConfig()}
	}

	cli := storage.OIDCClientCLI{
		ClientID:        *clientID,
		ClientSecret:    *clientSecret,
		RedirectURI:     *redirectURI,
		AnyRedirect:     *anyRedirect,
		SetClientID:     explicitFlags["client-id"],
		SetClientSecret: explicitFlags["client-secret"],
		SetRedirect:     explicitFlags["redirect-uri"],
		SetAnyRedirect:  explicitFlags["any-redirect"],
	}
	clientCfg, mergeWarns := cli.Apply(allClientCfgs[0])
	allClientCfgs[0] = clientCfg
	for _, w := range mergeWarns {
		s.logger.Warn("OIDC client redirect", "message", w)
	}

	// When any CLI field was set, flags override SQLite for the first client so the
	// next dashboard-only run is consistent. We persist the full list each startup.
	if err := s.sqliteStore.SaveOIDCClientConfigs(allClientCfgs); err != nil {
		s.logger.Error("Failed to persist OIDC client config", "error", err)
	}
	if cli.ShouldPersistOIDCClient() {
		s.logger.Info("OIDC client config: CLI flags applied over first persisted client",
			"client_id", clientCfg.ClientID, "redirect_uris", clientCfg.RedirectURIs,
		)
	}

	s.router.Use(httprate.LimitByIP(400, time.Minute))

	reg := []*storage.Client{storage.NativeClient("native", allClientCfgs[0].RedirectURIs...)}
	for _, c := range allClientCfgs {
		reg = append(reg, storage.WebClient(c.ClientID, c.ClientSecret, c.RedirectURIs...))
	}
	reg = append(reg, storage.WebClient("mcp", "secret", "http://localhost:9997/callback"))
	storage.RegisterClients(reg...)

	stor := storage.NewStorage(s.sqliteStore)
	stor.ReplaceWebClients(allClientCfgs)
	stor.Issuer = s.issuer
	s.engine.JWTResigner = stor.ResignIDToken

	// Load persisted OIDC config and apply to the runtime storage.
	if oidcCfg, err := s.sqliteStore.LoadOIDCConfig(); err == nil {
		stor.SetOIDCConfig(oidcCfg)
		s.logger.Info("OIDC config loaded", "access_token_lifetime", oidcCfg.AccessTokenLifetime, "refresh_token_lifetime", oidcCfg.RefreshTokenLifetime, "always_issue_refresh_token", oidcCfg.AlwaysIssueRefreshToken)
	}
	s.dash.OIDCStor = stor

	key, err := ensureCryptoKey(s.dbPath)
	if err != nil {
		log.Fatalf("Failed to ensure crypto key: %v", err)
	}
	keyFile := filepath.Join(dataDir(s.dbPath), "crypto.key")
	s.logger.Info("OIDC crypto key loaded", "path", keyFile)

	config := &op.Config{
		CryptoKey: key, DefaultLogoutRedirectURI: "/logged-out",
		CodeMethodS256: true, AuthMethodPost: true, AuthMethodPrivateKeyJWT: true,
		GrantTypeRefreshToken: true, RequestObjectSupported: true,
		SupportedUILocales:  []language.Tag{language.English},
		SupportedScopes:     oidcmeta.OPConfigSupportedScopes(),
		DeviceAuthorization: op.DeviceAuthorizationConfig{
			Lifetime: 5 * time.Minute, PollInterval: 5 * time.Second,
			UserFormPath: "/device", UserCode: op.UserCodeBase20,
		},
	}

	provider, err := op.NewOpenIDProvider(s.issuer, config, stor,
		op.WithAllowInsecure(), op.WithLogger(s.logger.WithGroup("op")),
	)
	if err != nil {
		log.Fatalf("Failed to create OpenID Provider: %v", err)
	}
	if err := oidcmeta.SelfCheckOAuthAS(s.issuer); err != nil {
		log.Fatalf("OIDC metadata self-check: %v", err)
	}

	authCallbackURL := op.AuthCallbackURL(provider)

	// Middleware: validate redirect_uri against regex patterns before the op library
	// performs its own exact/glob check. If it matches, inject the URI into the context
	// so GetClientByClientID can expose it as an exact match for this request only.
	s.router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/authorize" {
				clientID := r.URL.Query().Get("client_id")
				redirectURI := r.URL.Query().Get("redirect_uri")
				if clientID != "" && redirectURI != "" {
					if c := stor.GetClient(clientID); c != nil && c.MatchRedirectRegex(redirectURI) {
						r = r.WithContext(storage.ContextWithRegexValidatedURI(r.Context(), redirectURI))
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	})

	s.router.Get("/masso-logo.png", dashboard.ServeMassoLogo)
	s.router.Get("/login/username", func(w http.ResponseWriter, r *http.Request) {
		renderLogin(w, s.sqliteStore, r.URL.Query().Get("authRequestID"), "", "OIDC")
	})
	s.router.Post("/login/username", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		username, password, id := r.FormValue("username"), r.FormValue("password"), r.FormValue("authRequestID")
		if id == "" {
			renderLogin(w, s.sqliteStore, "", "No auth request - start login from the client app", "OIDC")
			return
		}
		if err := stor.CheckUsernamePassword(username, password, id); err != nil {
			renderLogin(w, s.sqliteStore, id, err.Error(), "OIDC")
			return
		}
		http.Redirect(w, r, authCallbackURL(r.Context(), id), http.StatusFound)
	})
	s.router.Get("/logged-out", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("Signed out successfully")) })

	s.router.Post("/register", handleDynReg(stor, s.logger))

	// ── RFC 7592 - Dynamic Client Management ───────────────────────────────
	s.router.Get("/register/{client_id}", func(w http.ResponseWriter, r *http.Request) {
		clID := chi.URLParam(r, "client_id")
		client := stor.GetDynamicClient(clID)
		if client == nil {
			http.Error(w, `{"error":"invalid_token","error_description":"client not found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"client_id":      client.GetID(),
			"redirect_uris":  client.RedirectURIs(),
			"grant_types":    []string{"authorization_code", "refresh_token"},
			"response_types": []string{"code"},
			"token_endpoint_auth_method": "client_secret_basic",
		})
	})
	s.router.Put("/register/{client_id}", func(w http.ResponseWriter, r *http.Request) {
		clID := chi.URLParam(r, "client_id")
		var body struct {
			RedirectURIs []string `json:"redirect_uris"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.RedirectURIs) == 0 {
			http.Error(w, `{"error":"invalid_client_metadata","error_description":"redirect_uris required"}`, http.StatusBadRequest)
			return
		}
		if !stor.UpdateDynamicClient(clID, body.RedirectURIs) {
			http.Error(w, `{"error":"invalid_token","error_description":"client not found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"client_id":     clID,
			"redirect_uris": body.RedirectURIs,
		})
	})
	s.router.Delete("/register/{client_id}", func(w http.ResponseWriter, r *http.Request) {
		clID := chi.URLParam(r, "client_id")
		if !stor.DeleteDynamicClient(clID) {
			http.Error(w, `{"error":"invalid_token","error_description":"client not found"}`, http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// ── RFC 9126 - PAR (zitadel/oidc handles the actual logic; we just ensure
	//   the route is registered on our router so the interceptor middleware fires)
	s.router.Post("/as/par", func(w http.ResponseWriter, r *http.Request) {
		// Forward to the zitadel provider's built-in PAR handler.
		// zitadel/oidc mounts PAR at /as/par relative to the issuer root.
		p := provider // capture provider
		p.ServeHTTP(w, r)
	})

	s.router.Get("/.well-known/oauth-protected-resource", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(oidcmeta.OAuthProtectedResource(s.issuer)); err != nil {
			s.logger.Error("encode protected resource metadata", "error", err)
		}
	})
	s.router.Get("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(oidcmeta.OAuthAuthorizationServer(s.issuer)); err != nil {
			s.logger.Error("encode authorization server metadata", "error", err)
		}
	})

	s.router.Mount("/", provider)

	dashURL := fmt.Sprintf("http://%s:%s/dashboard", s.dashHost, s.dashPort)
	scimBanner := ""
	if s.scimClient != nil {
		scimBanner = fmt.Sprintf(`
  ── SCIM Client (outbound to SP) ──────────────────────────────
  Target SP SCIM URL  :  %s
  Auth Type           :  %s
  Auto-import         :  enabled (runs on startup)
`, s.scimClient.Config.BaseURL, s.scimClient.Config.TokenType)
	}

	externalURL := "None (localhost only)"
	switch s.issuerSource {
	case "cloudflared":
		externalURL = s.issuer + " (Cloudflare)"
	case "flag":
		externalURL = s.issuer + " (--issuer)"
	}

	banner := fmt.Sprintf(`
  ╔══════════════════════════════════════════════════════════════╗
  ║           MASSO - OIDC Identity Provider (IdP)              ║
  ╚══════════════════════════════════════════════════════════════╝

  ── Server ────────────────────────────────────────────────────
  IdP (public)        :  0.0.0.0:%s  →  expose via tunnel
  Dashboard (local)   :  127.0.0.1:%s (never expose)
  Issuer              :  %s
  Database            :  %s
  Crypto Key          :  %s
  External URL        :  %s

  ── OIDC Endpoints (on IdP port) ──────────────────────────────
  Discovery           :  %s.well-known/openid-configuration
  Authorization       :  %sauthorize
  Token               :  %soauth/token
  UserInfo            :  %suserinfo
  JWKS                :  %skeys
  Dynamic Reg         :  %sregister
  Device Auth         :  %sdevice_authorization
  Revocation          :  %soauth/revoke
  Introspection       :  %soauth/introspect

  ── Configure Your Relying Party (SP) with ─────────────────────
  Client ID           :  %s
  Client Secret       :  %s
  Redirect URI        :  %s
  Scopes              :  openid profile email
  Grant Type          :  authorization_code
  Token Auth Method   :  client_secret_basic
%s
  Management Dashboard at: %s
`,
		s.port, s.dashPort,
		s.issuer, s.dbPath, keyFile,
		externalURL,
		s.issuer, s.issuer, s.issuer, s.issuer, s.issuer, s.issuer, s.issuer, s.issuer, s.issuer,
		clientCfg.ClientID, clientCfg.ClientSecret, strings.Join(clientCfg.RedirectURIs, ", "),
		scimBanner,
		dashURL,
	)

	// Graceful cleanup
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		if s.cfTunnelCmd != nil && s.cfTunnelCmd.Process != nil {
			s.logger.Info("Shutting down, killing Cloudflare Tunnel", "pid", s.cfTunnelCmd.Process.Pid)
			s.cfTunnelCmd.Process.Kill()
		}
		os.Exit(0)
	}()

	s.serve(banner)
}

func handleDynReg(stor *storage.Storage, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var regReq struct {
			RedirectURIs            []string `json:"redirect_uris"`
			ClientName              string   `json:"client_name"`
			TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
			GrantTypes              []string `json:"grant_types"`
			ResponseTypes           []string `json:"response_types"`
			LogoURI                 string   `json:"logo_uri,omitempty"`
			ClientURI               string   `json:"client_uri,omitempty"`
			PolicyURI               string   `json:"policy_uri,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&regReq); err != nil {
			http.Error(w, `{"error":"invalid_client_metadata"}`, http.StatusBadRequest)
			return
		}
		if len(regReq.RedirectURIs) == 0 {
			http.Error(w, `{"error":"invalid_redirect_uri","error_description":"at least one redirect_uri is required"}`, http.StatusBadRequest)
			return
		}
		newClientID := "dyn-" + uuid.NewString()[:8]
		newClientSecret := uuid.NewString()
		client := storage.DynamicWebClient(newClientID, newClientSecret, regReq.RedirectURIs)
		stor.RegisterDynamicClient(client)
		logger.Info("Dynamic client registered", "client_id", newClientID)

		resp := map[string]any{
			"client_id": newClientID, "client_secret": newClientSecret,
			"client_id_issued_at": time.Now().Unix(), "client_secret_expires_at": 0,
			"redirect_uris": regReq.RedirectURIs, "client_name": regReq.ClientName,
			"token_endpoint_auth_method": "client_secret_basic",
			"grant_types":                regReq.GrantTypes, "response_types": regReq.ResponseTypes,
		}
		if regReq.LogoURI != "" {
			resp["logo_uri"] = regReq.LogoURI
		}
		if regReq.ClientURI != "" {
			resp["client_uri"] = regReq.ClientURI
		}
		if regReq.PolicyURI != "" {
			resp["policy_uri"] = regReq.PolicyURI
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(resp)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Malicious SAML IdP
// ─────────────────────────────────────────────────────────────────────────────

func runSAML() {
	fs := flag.NewFlagSet("saml", flag.ExitOnError)
	acsURL := fs.String("acs", "", "Service Provider ACS URL")
	audience := fs.String("audience", "", "SP Entity ID / Audience")
	nodePort := fs.String("node-port", "7070", "Internal port for the Node.js SAML engine")

	s := bootstrap(fs, "saml")
	defer s.sqliteStore.Close()

	// Populate SAMLConfig from CLI flags so the dashboard UI shows their values.
	// Flags take precedence over whatever was last persisted to the database.
	if *acsURL != "" || *audience != "" {
		s.engine.Mu.Lock()
		if ec, ok := s.engine.Endpoints["/saml/sso"]; ok {
			if ec.SAMLConfig == nil {
				ec.SAMLConfig = &storage.SAMLConfig{}
			}
			if *acsURL != "" {
				ec.SAMLConfig.AcsUrl = *acsURL
			}
			if *audience != "" {
				ec.SAMLConfig.Audience = *audience
			}
		}
		s.engine.Mu.Unlock()
	}

	engineDir := "saml-engine"

	certPath, keyPath, err := ensureSAMLCerts(engineDir)
	if err != nil {
		log.Fatalf("Failed to ensure SAML certs: %v", err)
	}
	s.logger.Info("SAML certs ready", "cert", certPath, "key", keyPath)

	sessionSecret, err := ensureSAMLNodeSessionSecret(s.dbPath)
	if err != nil {
		log.Fatalf("SAML node session secret: %v", err)
	}

	nodeAddr := fmt.Sprintf("http://localhost:%s", *nodePort)
	nodeTarget, _ := url.Parse(nodeAddr)

	cmd := exec.Command("node", "server.js")
	cmd.Dir = engineDir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(),
		"SAML_PORT="+*nodePort,
		"SAML_ISSUER="+s.issuer,
		"SAML_ACS_URL="+*acsURL,
		"SAML_AUDIENCE="+*audience,
		"GO_INTERCEPT_URL=http://localhost:"+s.port,
		"DB_PATH="+s.dbPath,
		"SESSION_SECRET="+sessionSecret,
	)

	if err := cmd.Start(); err != nil {
		log.Fatalf("Failed to start SAML engine: %v", err)
	}
	s.logger.Info("SAML engine started", "pid", cmd.Process.Pid, "port", *nodePort)

	// Wait briefly for Node to be ready
	time.Sleep(2 * time.Second)

	// Reverse proxy to Node.js for SAML-specific routes
	proxy := httputil.NewSingleHostReverseProxy(nodeTarget)
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		s.logger.Error("SAML proxy error", "path", r.URL.Path, "error", err)
		http.Error(w, "SAML engine unavailable", http.StatusBadGateway)
	}

	s.router.Get("/masso-logo.png", dashboard.ServeMassoLogo)

	samlRoutes := []string{"/saml/sso", "/saml/slo", "/metadata", "/signin"}
	for _, route := range samlRoutes {
		route := route
		s.router.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
			if route == "/metadata" {
				q := r.URL.Query()
				issuer := s.issuer
				s.engine.Mu.Lock()
				if cfg, ok := s.engine.Endpoints["/saml/sso"]; ok && cfg.SAMLConfig != nil && cfg.SAMLConfig.IssuerID != "" {
					issuer = cfg.SAMLConfig.IssuerID
				}
				s.engine.Mu.Unlock()
				q.Set("issuer", issuer)
				r.URL.RawQuery = q.Encode()
			}
			// Node sees HTTP from this reverse proxy; forward the browser-facing host/proto
			// so express-session and redirects behave with Cloudflare / Quick Tunnel.
			if r.Header.Get("X-Forwarded-Host") == "" {
				r.Header.Set("X-Forwarded-Host", r.Host)
			}
			if r.Header.Get("X-Forwarded-Proto") == "" {
				if r.TLS != nil {
					r.Header.Set("X-Forwarded-Proto", "https")
				} else if strings.HasPrefix(strings.ToLower(s.issuer), "https:") {
					r.Header.Set("X-Forwarded-Proto", "https")
				} else {
					r.Header.Set("X-Forwarded-Proto", "http")
				}
			}
			proxy.ServeHTTP(w, r)
		})
	}

	// Login - shared between SAML and Go
	s.router.Get("/login/username", func(w http.ResponseWriter, r *http.Request) {
		renderLogin(w, s.sqliteStore, r.URL.Query().Get("authRequestID"), "", "SAML")
	})
	s.router.Post("/login/username", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		username := r.FormValue("username")
		password := r.FormValue("password")
		authReqID := r.FormValue("authRequestID")

		user := s.sqliteStore.GetUserByUsername(username)
		if user == nil || user.Password != password {
			renderLogin(w, s.sqliteStore, authReqID, "Invalid username or password", "SAML")
			return
		}

		// For SAML, redirect back to the Node.js signin with the authenticated user info
		userJSON, _ := json.Marshal(user)

		// Fetch SAML Config for the endpoint
		samlConfigJSON := ""
		s.engine.Mu.Lock()
		if eng, ok := s.engine.Endpoints["/saml/sso"]; ok && eng.SAMLConfig != nil {
			if b, err := json.Marshal(eng.SAMLConfig); err == nil {
				samlConfigJSON = string(b)
			}
		}
		s.engine.Mu.Unlock()

		redirectURL := fmt.Sprintf("/signin?authRequestID=%s&userJSON=%s&samlConfigJSON=%s",
			url.QueryEscape(authReqID),
			url.QueryEscape(string(userJSON)),
			url.QueryEscape(samlConfigJSON))
		http.Redirect(w, r, redirectURL, http.StatusFound)
	})

	// Internal API for Node.js to fetch user data and check intercepts
	s.router.Get("/internal/users/{username}", func(w http.ResponseWriter, r *http.Request) {
		username := chi.URLParam(r, "username")
		user := s.sqliteStore.GetUserByUsername(username)
		if user == nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(user)
	})

	// Internal API: Node.js sends pre-sign XML, Go holds it for interception
	s.router.Post("/internal/intercept-before-sign", func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			RequestID string `json:"request_id"`
			XML       string `json:"xml"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		s.engine.Mu.Lock()
		cfg := s.engine.Endpoints["/saml/sso"]
		mode := "passthrough"
		if cfg != nil {
			mode = cfg.Mode
		}
		s.engine.Mu.Unlock()

		if mode != "intercept" {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{"xml": payload.XML})
			return
		}

		start := time.Now()
		entryID := fmt.Sprintf("saml-%d", time.Now().UnixNano())
		pending := &interceptor.PendingRequest{
			ID:        entryID,
			Path:      "/saml/sso (before-sign)",
			Method:    "SAML",
			OrigReq:   payload.XML,
			OrigResp:  payload.XML,
			RespReady: make(chan []byte),
		}

		s.engine.Mu.Lock()
		s.engine.Pending[pending.ID] = pending
		s.engine.Mu.Unlock()

		select {
		case s.engine.WsChan <- pending:
		default:
		}

		s.logger.Info("SAML before-sign intercepted, waiting for release", "id", entryID)
		modifiedXML := <-pending.RespReady

		s.engine.Mu.Lock()
		delete(s.engine.Pending, pending.ID)
		s.engine.Mu.Unlock()

		s.engine.AppendFlow(&interceptor.FlowEntry{
			ID:         entryID,
			Timestamp:  start.Format(time.RFC3339),
			Method:     "SAML",
			Path:       "/saml/sso (before-sign)",
			Mode:       "intercept",
			Status:     200,
			DurationMs: time.Since(start).Milliseconds(),
			RawReq:     payload.XML,
			RawResp:    string(modifiedXML),
		})

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"xml": string(modifiedXML)})
	})

	// Graceful cleanup: kill Node child on Go exit
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		s.logger.Info("Shutting down, killing SAML engine", "pid", cmd.Process.Pid)
		cmd.Process.Kill()
		if s.cfTunnelCmd != nil && s.cfTunnelCmd.Process != nil {
			s.logger.Info("Shutting down, killing Cloudflare Tunnel", "pid", s.cfTunnelCmd.Process.Pid)
			s.cfTunnelCmd.Process.Kill()
		}
		os.Exit(0)
	}()
	go func() {
		cmd.Wait()
		s.logger.Info("SAML engine process exited")
	}()

	absCert, _ := filepath.Abs(certPath)
	dashURL := fmt.Sprintf("http://%s:%s/dashboard", s.dashHost, s.dashPort)

	scimBannerSAML := ""
	if s.scimClient != nil {
		scimBannerSAML = fmt.Sprintf(`
  ── SCIM Client (outbound to SP) ──────────────────────────────
  Target SP SCIM URL  :  %s
  Auth Type           :  %s
  Auto-import         :  enabled (runs on startup)
`, s.scimClient.Config.BaseURL, s.scimClient.Config.TokenType)
	}

	externalURLSAML := "None (localhost only)"
	switch s.issuerSource {
	case "cloudflared":
		externalURLSAML = s.issuer + " (Cloudflare)"
	case "flag":
		externalURLSAML = s.issuer + " (--issuer)"
	}

	banner := fmt.Sprintf(`
  ╔══════════════════════════════════════════════════════════════╗
  ║          MASSO - SAML 2.0 Identity Provider (IdP)           ║
  ╚══════════════════════════════════════════════════════════════╝

  ── Server ────────────────────────────────────────────────────
  IdP (public)        :  0.0.0.0:%s  →  expose via tunnel
  Dashboard (local)   :  127.0.0.1:%s (never expose)
  Issuer / Entity ID  :  %s
  Database            :  %s
  IdP Certificate     :  %s
  IdP Private Key     :  %s
  External URL        :  %s

  ── SAML Endpoints (on IdP port) ──────────────────────────────
  IdP Metadata (XML)  :  %smetadata
  SSO (POST/Redirect) :  %ssaml/sso
  SLO                 :  %ssaml/slo

  ── Configure Your Service Provider (SP) with ──────────────────
  IdP Entity ID       :  %s
  IdP SSO URL         :  %ssaml/sso
  IdP SLO URL         :  %ssaml/slo
  IdP Metadata URL    :  %smetadata
  IdP Certificate     :  %s
                         (import this file into your SP trust store)
  NameID Format       :  urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress
  Binding             :  urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST
  SP ACS URL (config) :  %s
  SP Audience (config):  %s
%s
  ── Default Test Users ─────────────────────────────────────────
  Username            :  testing@example.com  /  Password: verysecure
  Username            :  demo@example.com     /  Password: verysecure
  (manage users at %s)
`,
		s.port, s.dashPort,
		s.issuer, s.dbPath, absCert, keyPath, externalURLSAML,
		s.issuer, s.issuer, s.issuer,
		s.issuer, s.issuer, s.issuer, s.issuer, absCert,
		*acsURL, *audience,
		scimBannerSAML,
		dashURL,
	)
	s.serve(banner)
}
