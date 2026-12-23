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
	"strconv"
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

	"github.com/zitadel/oidc/v3/pkg/oidc"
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
        .card{background:#1a1710;padding:40px;border-radius:16px;width:400px;box-shadow:0 20px 60px rgba(0,0,0,.6);border:1px solid #35302a;border-top:3px solid var(--accent,#fe9832)}
        .idp-name{text-align:center;font-size:14px;font-weight:800;letter-spacing:.6px;text-transform:uppercase;color:var(--accent,#fe9832);margin-bottom:12px}
        .logo{text-align:center;margin-bottom:10px}
        .logo img{display:block;max-width:200px;width:100%;height:auto;margin:0 auto}
        .sub{text-align:center;color:#a39a8b;font-size:13px;margin-bottom:28px}
        label{display:block;font-size:13px;color:#a39a8b;margin-bottom:6px;margin-top:16px}
        input[type=text],input[type=password]{width:100%;padding:12px 14px;background:#242019;border:1px solid #35302a;color:#fcf3e2;border-radius:8px;font-size:15px;outline:none;transition:border .2s}
        input:focus{border-color:var(--accent,#fe9832)}
        button[type=submit]{width:100%;padding:14px;margin-top:24px;background:var(--accent,#fe9832);color:#0d0b08;border:none;border-radius:8px;font-size:16px;font-weight:700;cursor:pointer;transition:opacity .2s}
        button[type=submit]:hover{opacity:.85}
        .error{background:#e0525220;color:#e05252;padding:10px 14px;border-radius:8px;text-align:center;margin-bottom:16px;font-size:14px}
        .acct-pick{position:relative}
        .acct-pick-toggle{width:100%;padding:13px;margin:0;background:#242019;color:#fcf3e2;border:1px solid var(--accent,#fe9832);border-radius:8px;font-size:14px;font-weight:700;cursor:pointer;transition:opacity .2s}
        .acct-pick-toggle:hover{opacity:.82}
        .acct-pick-list{position:absolute;left:0;right:0;top:100%;margin-top:6px;background:#242019;border:1px solid #35302a;border-radius:8px;overflow:hidden;z-index:10;max-height:220px;overflow-y:auto;box-shadow:0 12px 32px rgba(0,0,0,.45)}
        .acct-pick-item{display:block;width:100%;padding:10px 14px;margin:0;background:transparent;color:#fcf3e2;border:none;border-bottom:1px solid #35302a;border-radius:0;font-size:14px;font-weight:400;text-align:left;cursor:pointer}
        .acct-pick-item:last-child{border-bottom:none}
        .acct-pick-item:hover{background:#35302a}
        .or-divider{display:flex;align-items:center;text-align:center;color:#6f6656;font-size:12px;font-weight:700;letter-spacing:1px;margin:18px 0}
        .or-divider::before,.or-divider::after{content:"";flex:1;border-bottom:1px solid #35302a}
        .or-divider::before{margin-right:12px}
        .or-divider::after{margin-left:12px}
    </style>
</head>
<body>
    <div class="card" id="login-card" data-accent="{{.Accent}}">
        {{if .IdPName}}<div class="idp-name">{{.IdPNameLead}}{{if .IdPNameTag}}<b>{{.IdPNameTag}}</b>{{end}}</div>{{end}}
        <div class="logo"><img src="/masso-logo.png" alt="maSSO" width="200" /></div>
        <div class="sub">{{.Protocol}} IdP - Sign in to continue</div>
        {{if .Error}}<div class="error">{{.Error}}</div>{{end}}
        {{if .Users}}
        <div class="acct-pick">
            <button type="button" class="acct-pick-toggle" id="acct-pick-btn">Pick test account</button>
            <div class="acct-pick-list" id="acct-pick-list" hidden>
                {{range .Users}}
                <button type="button" class="acct-pick-item" data-user="{{.Username}}" data-pass="{{.Password}}">{{.Label}}</button>
                {{end}}
            </div>
        </div>
        <div class="or-divider">OR</div>
        {{end}}
        <form method="POST" action="/login/username">
            <input type="hidden" name="authRequestID" value="{{.ID}}">
            <label>Username</label>
            <input type="text" name="username" placeholder="testing@example.com" autofocus required>
            <label>Password</label>
            <input type="password" name="password" placeholder="••••••••" required>
            <button type="submit">Sign In</button>
        </form>
        <script>
        (function(){
            var card=document.getElementById('login-card');
            if(card&&card.dataset.accent){card.style.setProperty('--accent',card.dataset.accent);}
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
    </div>
</body>
</html>`))

type loginPageUser struct {
	Username string
	Password string
	Label    string
}

type loginPageData struct {
	ID          string
	Error       string
	Protocol    string
	IdPName     string // duo mode: the IdP being signed into; empty in single mode
	IdPNameLead string // IdPName minus a trailing single-char token (e.g. "IdP ")
	IdPNameTag  string // trailing single-char token, bolded in the UI (e.g. "A")
	Accent      string // accent hex color for theming (per-IdP in duo mode)
	Users       []loginPageUser
}

// splitTrailingTag separates a trailing single-character token (like the "A" in
// "IdP A") from the rest of the name so the UI can render it in bold. Returns the
// leading part (including the separating space) and the tag, or (name, "") if the
// name does not end in a lone character.
func splitTrailingTag(name string) (lead, tag string) {
	trimmed := strings.TrimRight(name, " ")
	if idx := strings.LastIndex(trimmed, " "); idx >= 0 {
		if last := trimmed[idx+1:]; len([]rune(last)) == 1 {
			return trimmed[:idx+1], last
		}
	}
	return name, ""
}

func renderLogin(w http.ResponseWriter, users storage.UserStore, id, errMsg, protocol, idpName, accent string, showAccountPicker bool) {
	if accent == "" {
		accent = "#fe9832"
	}
	lead, tag := splitTrailingTag(idpName)
	data := loginPageData{ID: id, Error: errMsg, Protocol: protocol, IdPName: idpName, IdPNameLead: lead, IdPNameTag: tag, Accent: accent}

	if showAccountPicker {
		for _, u := range users.ListUsers() {
			label := u.Username
			if u.FirstName != "" || u.LastName != "" {
				label = strings.TrimSpace(u.Username + ", " + strings.TrimSpace(u.FirstName+" "+u.LastName))
			}
			data.Users = append(data.Users, loginPageUser{
				Username: u.Username,
				Password: u.Password,
				Label:    label,
			})
		}
	}

	loginTemplate.Execute(w, data)
}

// deviceTemplate is the RFC 8628 user-facing approval form served at the
// device flow's UserFormPath ("/device", set in the op.Config below). Without
// this page the flow could start (/device_authorization) and poll
// (/oauth/token), but a user had no way to actually enter their user_code and
// approve/deny the request - the library only uses UserFormPath to build the
// verification_uri it returns; it does not serve this page itself.
var deviceTemplate = template.Must(template.New("device").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Device Sign In - maSSO</title>
    <link rel="icon" type="image/png" href="/masso-logo.png">
    <link rel="apple-touch-icon" href="/masso-logo.png">
    <style>
        *{box-sizing:border-box;margin:0;padding:0}
        body{font-family:system-ui,-apple-system,sans-serif;background:#0d0b08;color:#fcf3e2;display:flex;justify-content:center;align-items:center;min-height:100vh}
        .card{background:#1a1710;padding:40px;border-radius:16px;width:400px;box-shadow:0 20px 60px rgba(0,0,0,.6);border:1px solid #35302a;border-top:3px solid var(--accent,#fe9832)}
        .idp-name{text-align:center;font-size:14px;font-weight:800;letter-spacing:.6px;text-transform:uppercase;color:var(--accent,#fe9832);margin-bottom:12px}
        .logo{text-align:center;margin-bottom:10px}
        .logo img{display:block;max-width:200px;width:100%;height:auto;margin:0 auto}
        .sub{text-align:center;color:#a39a8b;font-size:13px;margin-bottom:28px}
        label{display:block;font-size:13px;color:#a39a8b;margin-bottom:6px;margin-top:16px}
        input[type=text],input[type=password]{width:100%;padding:12px 14px;background:#242019;border:1px solid #35302a;color:#fcf3e2;border-radius:8px;font-size:15px;outline:none;transition:border .2s}
        input[type=text]#user_code{text-align:center;letter-spacing:2px;font-weight:700;text-transform:uppercase}
        input:focus{border-color:var(--accent,#fe9832)}
        .btn-row{display:flex;gap:10px;margin-top:24px}
        button{flex:1;padding:14px;background:var(--accent,#fe9832);color:#0d0b08;border:none;border-radius:8px;font-size:16px;font-weight:700;cursor:pointer;transition:opacity .2s}
        button:hover{opacity:.85}
        button.deny{background:transparent;color:#a39a8b;border:1px solid #35302a}
        .error{background:#e0525220;color:#e05252;padding:10px 14px;border-radius:8px;text-align:center;margin-bottom:16px;font-size:14px}
        .success{background:#4ec36f20;color:#4ec36f;padding:14px;border-radius:8px;text-align:center;font-size:14px}
    </style>
</head>
<body>
    <div class="card" id="device-card" data-accent="{{.Accent}}">
        {{if .IdPName}}<div class="idp-name">{{.IdPNameLead}}{{if .IdPNameTag}}<b>{{.IdPNameTag}}</b>{{end}}</div>{{end}}
        <div class="logo"><img src="/masso-logo.png" alt="maSSO" width="200" /></div>
        <div class="sub">{{.Protocol}} Device Sign In</div>
        {{if .Error}}<div class="error">{{.Error}}</div>{{end}}
        {{if .Success}}
        <div class="success">{{.Success}}</div>
        {{else}}
        <form method="POST" action="/device">
            <label>Device Code</label>
            <input type="text" id="user_code" name="user_code" value="{{.UserCode}}" placeholder="XXXX-XXXX" required autofocus>
            <label>Username</label>
            <input type="text" name="username" placeholder="testing@example.com" required>
            <label>Password</label>
            <input type="password" name="password" placeholder="••••••••" required>
            <div class="btn-row">
                <button type="submit" name="action" value="approve">Approve</button>
                <button type="submit" name="action" value="deny" class="deny">Deny</button>
            </div>
        </form>
        {{end}}
        <script>
        (function(){
            var card=document.getElementById('device-card');
            if(card&&card.dataset.accent){card.style.setProperty('--accent',card.dataset.accent);}
        })();
        </script>
    </div>
</body>
</html>`))

type devicePageData struct {
	UserCode    string
	Error       string
	Success     string
	Protocol    string
	IdPName     string
	IdPNameLead string
	IdPNameTag  string
	Accent      string
}

func renderDevicePage(w http.ResponseWriter, userCode, errMsg, successMsg, protocol, idpName, accent string) {
	if accent == "" {
		accent = "#fe9832"
	}
	lead, tag := splitTrailingTag(idpName)
	deviceTemplate.Execute(w, devicePageData{
		UserCode: userCode, Error: errMsg, Success: successMsg, Protocol: protocol,
		IdPName: idpName, IdPNameLead: lead, IdPNameTag: tag, Accent: accent,
	})
}

// normalizeUserCode uppercases and re-inserts the dash RFC 8628 device codes
// use (op.UserCodeBase20: 8 chars, dash every 4, e.g. "VMWT-WRLG"), so a user
// typing the code back lowercase or without the dash still matches the exact
// string StoreDeviceAuthorization indexed it under.
func normalizeUserCode(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(raw) {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if len(s) != 8 {
		return strings.ToUpper(strings.TrimSpace(raw)) // let the lookup fail naturally
	}
	return s[:4] + "-" + s[4:]
}

// handleDeviceApproval serves the RFC 8628 user-facing approval page for one
// IdP instance. stor is that instance's own Storage (holds the pending device
// codes to approve/deny); users is the shared user database (sqliteStore) used
// to check the submitted username/password, matching renderLogin's pattern.
func handleDeviceApproval(stor *storage.Storage, users storage.UserStore, protocol, idpName, accent string) (get, post http.HandlerFunc) {
	get = func(w http.ResponseWriter, r *http.Request) {
		renderDevicePage(w, r.URL.Query().Get("user_code"), "", "", protocol, idpName, accent)
	}
	post = func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		userCode := normalizeUserCode(r.FormValue("user_code"))
		if userCode == "" {
			renderDevicePage(w, "", "Device code is required", "", protocol, idpName, accent)
			return
		}
		if _, err := stor.GetDeviceAuthorizationByUserCode(r.Context(), userCode); err != nil {
			renderDevicePage(w, r.FormValue("user_code"), "Invalid or expired device code", "", protocol, idpName, accent)
			return
		}
		if r.FormValue("action") == "deny" {
			stor.DenyDeviceAuthorization(r.Context(), userCode)
			renderDevicePage(w, "", "", "Request denied. You can close this window.", protocol, idpName, accent)
			return
		}
		username, password := r.FormValue("username"), r.FormValue("password")
		user := users.GetUserByUsername(username)
		if user == nil || user.Password != password {
			renderDevicePage(w, r.FormValue("user_code"), "Invalid username or password", "", protocol, idpName, accent)
			return
		}
		if err := stor.CompleteDeviceAuthorization(r.Context(), userCode, user.ID); err != nil {
			renderDevicePage(w, r.FormValue("user_code"), err.Error(), "", protocol, idpName, accent)
			return
		}
		renderDevicePage(w, "", "", "Device authorized! You can close this window and return to your device.", protocol, idpName, accent)
	}
	return get, post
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
	port              string
	dashPort          string
	dashHost          string
	dbPath            string
	issuer            string
	issuerSource      string // "cloudflared", "flag", or "default"
	logger            *slog.Logger
	sqliteStore       *storage.SQLiteStore
	engine            *interceptor.Engine
	dash              *dashboard.Dashboard
	router            chi.Router
	dashRouter        chi.Router
	scimClient        *massoSCIM.Client
	cfTunnelCmd       *exec.Cmd
	cfTunnelCmdB      *exec.Cmd // duo mode: IdP B's cloudflared tunnel (nil if none)
	showAccountPicker bool

	// Duo mode fields
	duoMode bool
	portB   string
	issuerB string // duo mode: IdP B public issuer (tunnel URL; empty ⇒ localhost)
	nameA   string
	nameB   string
	colorA  string
	colorB  string
}

// aName returns the label for IdP A on the login page: the configured name in
// duo mode, or empty in single mode (where no per-IdP label is shown).
func (s *sharedState) aName() string {
	if s.duoMode {
		return s.nameA
	}
	return ""
}

// killTunnels terminates any running cloudflared tunnels — IdP A's and, in duo
// mode, IdP B's. Safe to call when no tunnels were started (both fields nil).
func (s *sharedState) killTunnels() {
	for _, c := range []*exec.Cmd{s.cfTunnelCmd, s.cfTunnelCmdB} {
		if c != nil && c.Process != nil {
			s.logger.Info("Shutting down, killing Cloudflare Tunnel", "pid", c.Process.Pid)
			c.Process.Kill()
		}
	}
}

// startQuickTunnel launches a cloudflared quick tunnel for the given local port
// and returns the public trycloudflare URL and the running process. It returns an
// error (rather than exiting) so callers can decide whether a failure is fatal
// (IdP A) or should fall back to a localhost issuer (IdP B in duo mode).
func startQuickTunnel(port string) (string, *exec.Cmd, error) {
	// We read stderr because cloudflared prints its logs (and the URL) there.
	cmd := exec.Command("cloudflared", "tunnel", "--url", "http://localhost:"+port)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return "", nil, fmt.Errorf("create stderr pipe for cloudflared: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return "", nil, fmt.Errorf("start cloudflared (is it installed?): %w", err)
	}

	// Parse output for the trycloudflare.com URL.
	// Example: |  https://name-name-name-name.trycloudflare.com
	urlRegex := regexp.MustCompile(`https://[a-zA-Z0-9-]+\.trycloudflare\.com`)
	foundURL := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stderr)
		sent := false
		for scanner.Scan() {
			if !sent {
				if match := urlRegex.FindString(scanner.Text()); match != "" && match != "https://api.trycloudflare.com" {
					foundURL <- match
					sent = true
				}
			}
			// Keep draining stderr for the life of the process even after the URL
			// is found. cloudflared logs continuously (edge connections, keepalives);
			// if we stopped reading, the ~64KB OS pipe buffer would eventually fill
			// and cloudflared would block on write, stalling the tunnel. The loop
			// ends when cloudflared exits and closes stderr.
		}
	}()

	select {
	case u := <-foundURL:
		return u, cmd, nil
	case <-time.After(20 * time.Second):
		cmd.Process.Kill()
		return "", nil, fmt.Errorf("timed out waiting for cloudflared tunnel URL for port %s", port)
	}
}

func bootstrap(fs *flag.FlagSet, mode string) *sharedState {
	portFlag := fs.String("port", "8081", "Port to listen on (IdP endpoints)")
	dashPortFlag := fs.String("dash-port", "8082", "Port for the attacker dashboard (keep local)")
	dashHostFlag := fs.String("dash-host", "127.0.0.1", "Host to bind the dashboard on (use 0.0.0.0 inside Docker)")
	issuerFlag := fs.String("issuer", "", "Public issuer URL (e.g. https://abc.ngrok-free.app/). Defaults to http://localhost:<port>/")
	dbPath := fs.String("db", "data.db", "SQLite database path")

	cfEnabled := fs.Bool("cloudflared", false, "Tunnel IdP port through cloudflared (trycloudflare.com) and use its URL as issuer")
	showAccountPicker := fs.Bool("show-account-picker", false, "Show the account picker on the login page")

	scimURL := fs.String("scim-url", "", "Target SP SCIM base URL (enables SCIM client mode)")
	scimToken := fs.String("scim-token", "", "Bearer token for SCIM API (issued by SP)")
	scimTokenType := fs.String("scim-token-type", "Bearer", "Auth scheme: Bearer, Basic, or custom header name")
	scimTLSSkip := fs.Bool("scim-tls-skip-verify", false, "Skip TLS cert verification for SCIM requests")

	duoFlag := fs.Bool("duo", false, "Run two IdP instances on --port and --port-b (duo mode)")
	portBFlag := fs.String("port-b", "", "Port for the second IdP in duo mode (defaults to --port + 2, skipping the default --dash-port)")
	nameAFlag := fs.String("name-a", "IdP A", "Name label for the first IdP in duo mode")
	nameBFlag := fs.String("name-b", "IdP B", "Name label for the second IdP in duo mode")
	colorAFlag := fs.String("color-a", "#fe9832", "Accent hex color for the first IdP in duo mode")
	colorBFlag := fs.String("color-b", "#4a9eff", "Accent hex color for the second IdP in duo mode")

	fs.Parse(os.Args[1:])

	// Reject single-IdP "quick setup" flags in duo mode, before any tunnel or
	// subprocess is started below - checking after bootstrap() returns would be
	// too late, since cloudflared may already be running by then. In duo mode
	// these flags no longer have one clear target: --acs/--audience only ever
	// apply to IdP A (IdP B keeps its own independent, empty-until-configured
	// SAMLConfig), and the OIDC client list is shared across both IdPs, so a
	// CLI shortcut invites confusion about which of the two IdPs it was "for".
	// Once both instances are up, the dashboard's Settings tab is the one place
	// to configure each IdP - single mode keeps these flags for fast one-shot runs.
	if *duoFlag {
		explicitFlags := make(map[string]bool)
		fs.Visit(func(f *flag.Flag) { explicitFlags[f.Name] = true })
		quickSetupFlags := []string{"client-id", "client-secret", "redirect-uri", "any-redirect", "acs", "audience"}
		for _, name := range quickSetupFlags {
			if explicitFlags[name] {
				log.Fatalf("--%s is not supported with --duo (start duo mode with --duo alone, then configure each IdP from the dashboard's Settings tab once both are up)", name)
			}
		}
	}

	issuer := *issuerFlag

	// Resolve portB for duo mode up front so a second tunnel can target it below.
	// Default is port+2 (not port+1) to avoid colliding with the default --dash-port (port+1).
	portB := *portBFlag
	if *duoFlag && portB == "" {
		portAInt, _ := strconv.Atoi(*portFlag)
		portB = strconv.Itoa(portAInt + 2)
	}
	if *duoFlag {
		if portB == *portFlag {
			log.Fatalf("--port-b (%s) must differ from --port (%s)", portB, *portFlag)
		}
		if portB == *dashPortFlag {
			log.Fatalf("--port-b (%s) collides with --dash-port (%s); set --port-b or --dash-port explicitly", portB, *dashPortFlag)
		}
	}

	// cfCmd/cfCmdB are the cloudflared tunnels for IdP A and (duo mode) IdP B.
	// issuerB carries IdP B's public issuer when it is tunneled; empty otherwise,
	// in which case duo setup falls back to http://localhost:<port-b>/.
	var cfCmd, cfCmdB *exec.Cmd
	var issuerB string
	if *cfEnabled {
		slog.Info("Establishing Cloudflare Tunnel (quick tunnel)...")
		u, cmd, err := startQuickTunnel(*portFlag)
		if err != nil {
			log.Fatalf("Fatal: %v. Check your internet connection or cloudflared logs.", err)
		}
		issuer, cfCmd = u, cmd
		slog.Info("Cloudflare Tunnel established", "instance", "A", "url", issuer)

		// Duo mode: give IdP B its own tunnel so it is publicly reachable too.
		// A failed second tunnel is non-fatal — fall back to a localhost issuer so
		// a flaky B tunnel never aborts the whole run.
		if *duoFlag {
			slog.Info("Establishing Cloudflare Tunnel for IdP B...")
			if ub, cmdB, tErr := startQuickTunnel(portB); tErr == nil {
				issuerB, cfCmdB = ub, cmdB
				slog.Info("Cloudflare Tunnel established", "instance", "B", "url", issuerB)
			} else {
				slog.Warn("IdP B Cloudflare Tunnel failed; using localhost issuer for IdP B", "error", tErr)
			}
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
	// For a user-provided issuer with no explicit port over http (typical of a
	// public host with direct access and no reverse proxy), advertise endpoints
	// on the port the IdP actually listens on. https issuers (TLS/tunnel on 443)
	// and issuers that already carry an explicit port are left untouched, so a
	// reverse-proxy setup can override by specifying the port (e.g. :80).
	if issuerSource == "flag" {
		if adjusted, changed := appendIssuerPort(issuer, *portFlag); changed {
			slog.Warn("Issuer had no explicit port; appended the IdP listen port so advertised endpoints are reachable for direct access",
				"original", strings.TrimRight(*issuerFlag, "/")+"/", "issuer", adjusted,
				"hint", "if a reverse proxy fronts the IdP on a standard port, set --issuer with an explicit port (e.g. http://host:80/) to override")
			issuer = adjusted
		}
	}
	if !strings.HasSuffix(issuer, "/") {
		issuer += "/"
	}
	// Normalize IdP B's tunnel issuer the same way (localhost fallbacks already
	// carry a trailing slash), so A and B advertise a consistent issuer format.
	if issuerB != "" && !strings.HasSuffix(issuerB, "/") {
		issuerB += "/"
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

	// Load persisted endpoint configs for instance 0 (single mode / duo IdP A).
	// Each instance's config is stored and retrieved separately by index; the
	// second duo instance loads its own config (index 1) in the duo branch below.
	if saved, loadErr := sqliteStore.LoadEndpointConfigs(0); loadErr == nil {
		eng.Mu.Lock()
		for path, cfg := range saved {
			if ec, ok := eng.Endpoints[path]; ok {
				ec.Mode = cfg.Mode
				ec.MockResponse = cfg.MockResponse
				ec.SAMLConfig = cfg.SAMLConfig
			}
		}
		eng.Mu.Unlock()
		logger.Info("Loaded persisted endpoint configs", "instance", 0, "count", len(saved))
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
		issuerSource:      issuerSource,
		logger:            logger, sqliteStore: sqliteStore,
		engine: eng, dash: dash, router: router, dashRouter: dashRouter,
		scimClient:        sc,
		cfTunnelCmd:       cfCmd,
		cfTunnelCmdB:      cfCmdB,
		showAccountPicker: *showAccountPicker,
		duoMode:           *duoFlag,
		portB:             portB,
		issuerB:           issuerB,
		nameA:             *nameAFlag,
		nameB:             *nameBFlag,
		colorA:            *colorAFlag,		colorB:            *colorBFlag,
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

// appendIssuerPort appends listenPort to an http issuer that has no explicit
// port, so a public host with direct access advertises endpoints on the port the
// IdP actually listens on. It returns the issuer unchanged (changed=false) when
// the issuer already has a port, is not http (e.g. an https tunnel on 443), or
// cannot be parsed.
func appendIssuerPort(issuer, listenPort string) (string, bool) {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return issuer, false
	}
	if u.Port() != "" {
		return issuer, false // explicit port -> respect it (override hook)
	}
	if u.Scheme != "http" {
		return issuer, false // https / other -> assume standard port or TLS proxy
	}
	u.Host = u.Hostname() + ":" + listenPort
	return u.String(), true
}

// ensureSAMLCerts checks for SAML IdP cert/key in the engine directory.
// If missing, generates a fresh 2048-bit RSA key and self-signed X.509 cert.
// Returns the paths to the cert and key files.
func ensureSAMLCerts(engineDir string) (certPath, keyPath string, err error) {
	certPath = filepath.Join(engineDir, "idp-public-cert.pem")
	keyPath = filepath.Join(engineDir, "idp-private-key.pem")
	return certPath, keyPath, ensureSAMLCertPair(engineDir, certPath, keyPath, "MASSO SAML IdP")
}

// ensureSAMLCertPair generates a self-signed RSA keypair at the given paths if
// either file is missing, and is a no-op if both already exist. Each duo-mode
// SAML instance passes distinct paths so IdP A and IdP B sign with their own key.
func ensureSAMLCertPair(engineDir, certPath, keyPath, commonName string) error {
	if fileExists(certPath) && fileExists(keyPath) {
		return nil
	}

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("generate RSA key: %w", err)
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"MASSO"}},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privKey.PublicKey, privKey)
	if err != nil {
		return fmt.Errorf("create certificate: %w", err)
	}

	if err := os.MkdirAll(engineDir, 0o755); err != nil {
		return fmt.Errorf("create engine dir: %w", err)
	}

	certFile, err := os.OpenFile(certPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if err := pem.Encode(certFile, &pem.Block{Type: "CERTIFICATE", Bytes: certDER}); err != nil {
		certFile.Close()
		return fmt.Errorf("write cert PEM: %w", err)
	}
	certFile.Close()

	keyFile, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := pem.Encode(keyFile, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privKey)}); err != nil {
		keyFile.Close()
		return fmt.Errorf("write key PEM: %w", err)
	}
	keyFile.Close()

	return nil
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
// Terminal banner rendering (afl-fuzz-style boxes, one per active IdP)
// ─────────────────────────────────────────────────────────────────────────────

// isTTY reports whether f is an interactive terminal (character device). We only
// emit ANSI color when a human is watching, never into pipes or log files.
func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// hexANSI converts a #rrggbb accent to a 24-bit ANSI foreground escape plus the
// reset sequence. It returns empty strings when color is off or the hex is
// invalid, so callers can concatenate the results unconditionally.
func hexANSI(hex string, on bool) (open, reset string) {
	if !on {
		return "", ""
	}
	h := strings.TrimPrefix(strings.TrimSpace(hex), "#")
	if len(h) != 6 {
		return "", ""
	}
	v, err := strconv.ParseUint(h, 16, 32)
	if err != nil {
		return "", ""
	}
	return fmt.Sprintf("\x1b[38;2;%d;%d;%dm", (v>>16)&0xff, (v>>8)&0xff, v&0xff), "\x1b[0m"
}

// renderIdPBox draws one afl-style box with the IdP's title in the top border and
// each line left-aligned inside. The box width adapts to the longest line so long
// tunnel URLs are never truncated. Border and title are tinted with the accent
// hex when color is active; the body text is left uncolored for readability.
func renderIdPBox(title, accent string, colorOn bool, lines []string) string {
	runes := func(s string) int { return len([]rune(s)) }
	// inner = columns between the two vertical bars (includes the 1-space left pad).
	inner := runes(title) + 4 // room for "─ title ─"
	for _, l := range lines {
		if n := runes(l) + 2; n > inner { // 1 space each side
			inner = n
		}
	}
	col, rst := hexANSI(accent, colorOn)
	var b strings.Builder
	titleSeg := "─ " + title + " "
	dashes := inner - runes(titleSeg)
	if dashes < 0 {
		dashes = 0
	}
	b.WriteString("  " + col + "┌" + titleSeg + strings.Repeat("─", dashes) + "┐" + rst + "\n")
	for _, l := range lines {
		pad := inner - 1 - runes(l)
		if pad < 0 {
			pad = 0
		}
		b.WriteString("  " + col + "│" + rst + " " + l + strings.Repeat(" ", pad) + col + "│" + rst + "\n")
	}
	b.WriteString("  " + col + "└" + strings.Repeat("─", inner) + "┘" + rst + "\n")
	return b.String()
}

// externalURLLabel renders the "External URL" value for one issuer given how the
// issuer was resolved (cloudflared tunnel, --issuer flag, or plain localhost).
func externalURLLabel(issuer, source string) string {
	switch source {
	case "cloudflared":
		return issuer + " (Cloudflare)"
	case "flag":
		return issuer + " (--issuer)"
	default:
		return "None (localhost only)"
	}
}

// oidcIdPLines returns the per-IdP body lines (listen addr, issuer, endpoints)
// for an OIDC box. Every endpoint is derived from that instance's own issuer so
// duo IdP A and IdP B advertise their distinct tunnel URLs.
func oidcIdPLines(port, issuer, source string) []string {
	return []string{
		"Listen        :  0.0.0.0:" + port + "  -> expose via tunnel",
		"Issuer        :  " + issuer,
		"External URL  :  " + externalURLLabel(issuer, source),
		"",
		"OIDC Endpoints:",
		"  Discovery      :  " + issuer + ".well-known/openid-configuration",
		"  Authorization  :  " + issuer + "authorize",
		"  Token          :  " + issuer + "oauth/token",
		"  UserInfo       :  " + issuer + "userinfo",
		"  JWKS           :  " + issuer + "keys",
		"  Dynamic Reg    :  " + issuer + "register",
		"  Device Auth    :  " + issuer + "device_authorization",
		"  Revocation     :  " + issuer + "revoke",
		"  Introspection  :  " + issuer + "oauth/introspect",
	}
}

// samlIdPLines returns the per-IdP body lines for a SAML box.
func samlIdPLines(port, issuer, source, certPath string) []string {
	return []string{
		"Listen        :  0.0.0.0:" + port + "  -> expose via tunnel",
		"Issuer / EID  :  " + issuer,
		"External URL  :  " + externalURLLabel(issuer, source),
		"Certificate   :  " + certPath,
		"                 (import this cert into the SP trust store)",
		"",
		"SAML Endpoints:",
		"  Metadata (XML) :  " + issuer + "metadata",
		"  SSO           :  " + issuer + "saml/sso",
		"  SLO           :  " + issuer + "saml/slo",
	}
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

	// Load persisted OIDC config (instance 0) and apply to the runtime storage.
	if oidcCfg, err := s.sqliteStore.LoadOIDCConfig(0); err == nil {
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
		SupportedUILocales: []language.Tag{language.English},
		SupportedScopes:    oidcmeta.OPConfigSupportedScopes(),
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
		renderLogin(w, s.sqliteStore, r.URL.Query().Get("authRequestID"), "", "OIDC", s.aName(), s.colorA, s.showAccountPicker)
	})
	s.router.Post("/login/username", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		username, password, id := r.FormValue("username"), r.FormValue("password"), r.FormValue("authRequestID")
		if id == "" {
			renderLogin(w, s.sqliteStore, "", "No auth request - start login from the client app", "OIDC", s.aName(), s.colorA, s.showAccountPicker)
			return
		}
		if err := stor.CheckUsernamePassword(username, password, id); err != nil {
			renderLogin(w, s.sqliteStore, id, err.Error(), "OIDC", s.aName(), s.colorA, s.showAccountPicker)
			return
		}
		http.Redirect(w, r, authCallbackURL(r.Context(), id), http.StatusFound)
	})
	s.router.Get("/logged-out", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("Signed out successfully")) })

	deviceGet, devicePost := handleDeviceApproval(stor, s.sqliteStore, "OIDC", s.aName(), s.colorA)
	s.router.Get("/device", deviceGet)
	s.router.Post("/device", devicePost)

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
			"client_id":                  client.GetID(),
			"redirect_uris":              client.RedirectURIs(),
			"grant_types":                []string{"authorization_code", "refresh_token"},
			"response_types":             []string{"code"},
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

	s.router.Post("/oauth/token", tokenExchangeGuard(provider))
	s.router.Get("/.well-known/openid-configuration", discoveryHandler(s.issuer, provider, stor))
	s.router.Post("/oauth/introspect", introspectionGuard(provider, stor, provider))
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

	// The startup banner is assembled after the duo block below, so IdP B's
	// tunnel issuer (if any) is known and gets its own box.

	// ── Duo mode: spin up a second OIDC instance on portB ────────────────────
	if s.duoMode {
		icA := &dashboard.InstanceConfig{
			Index:        0,
			Name:         s.nameA,
			Color:        s.colorA,
			Port:         s.port,
			Mode:         "oidc",
			Issuer:       s.issuer,
			IssuerSource: s.issuerSource,
			Engine:       s.engine,
			OIDCStor:     stor,
		}

		// IdP B issuer: its own public tunnel URL when --cloudflared tunneled it,
		// otherwise localhost.
		issuerB := s.issuerB
		issuerBSource := "cloudflared"
		if issuerB == "" {
			issuerB = fmt.Sprintf("http://localhost:%s/", s.portB)
			issuerBSource = "default"
		}

		engB := interceptor.NewEngine(s.logger, "oidc")

		// Instance B (index 1) loads its own persisted endpoint configs, kept
		// separate from instance A's by the instance-keyed store.
		if savedB, loadErr := s.sqliteStore.LoadEndpointConfigs(1); loadErr == nil {
			engB.Mu.Lock()
			for path, cfg := range savedB {
				if ec, ok := engB.Endpoints[path]; ok {
					ec.Mode = cfg.Mode
					ec.MockResponse = cfg.MockResponse
					ec.SAMLConfig = cfg.SAMLConfig
				}
			}
			engB.Mu.Unlock()
			s.logger.Info("Loaded persisted endpoint configs", "instance", 1, "count", len(savedB))
		}

		storB := storage.NewStorage(s.sqliteStore)
		storB.ReplaceWebClients(allClientCfgs)
		storB.Issuer = issuerB
		engB.JWTResigner = storB.ResignIDToken
		if oidcCfgB, err := s.sqliteStore.LoadOIDCConfig(1); err == nil {
			storB.SetOIDCConfig(oidcCfgB)
		}

		providerB, err := op.NewOpenIDProvider(issuerB, config, storB,
			op.WithAllowInsecure(), op.WithLogger(s.logger.WithGroup("op-b")),
		)
		if err != nil {
			log.Fatalf("Failed to create OIDC Provider B: %v", err)
		}
		authCallbackURLB := op.AuthCallbackURL(providerB)

		routerB := chi.NewRouter()
		routerB.Use(engB.Middleware)
		routerB.Use(httprate.LimitByIP(400, time.Minute))
		routerB.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/authorize" {
					cID := r.URL.Query().Get("client_id")
					rURI := r.URL.Query().Get("redirect_uri")
					if cID != "" && rURI != "" {
						if c := storB.GetClient(cID); c != nil && c.MatchRedirectRegex(rURI) {
							r = r.WithContext(storage.ContextWithRegexValidatedURI(r.Context(), rURI))
						}
					}
				}
				next.ServeHTTP(w, r)
			})
		})
		routerB.Get("/masso-logo.png", dashboard.ServeMassoLogo)
		routerB.Get("/login/username", func(w http.ResponseWriter, r *http.Request) {
			renderLogin(w, s.sqliteStore, r.URL.Query().Get("authRequestID"), "", "OIDC", s.nameB, s.colorB, s.showAccountPicker)
		})
		routerB.Post("/login/username", func(w http.ResponseWriter, r *http.Request) {
			r.ParseForm()
			username, password, id := r.FormValue("username"), r.FormValue("password"), r.FormValue("authRequestID")
			if id == "" {
				renderLogin(w, s.sqliteStore, "", "No auth request - start login from the client app", "OIDC", s.nameB, s.colorB, s.showAccountPicker)
				return
			}
			if err := storB.CheckUsernamePassword(username, password, id); err != nil {
				renderLogin(w, s.sqliteStore, id, err.Error(), "OIDC", s.nameB, s.colorB, s.showAccountPicker)
				return
			}
			http.Redirect(w, r, authCallbackURLB(r.Context(), id), http.StatusFound)
		})
		routerB.Get("/logged-out", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("Signed out successfully")) })

		deviceGetB, devicePostB := handleDeviceApproval(storB, s.sqliteStore, "OIDC", s.nameB, s.colorB)
		routerB.Get("/device", deviceGetB)
		routerB.Post("/device", devicePostB)

		routerB.Post("/register", handleDynReg(storB, s.logger))
		routerB.Get("/register/{client_id}", func(w http.ResponseWriter, r *http.Request) {
			clID := chi.URLParam(r, "client_id")
			client := storB.GetDynamicClient(clID)
			if client == nil {
				http.Error(w, `{"error":"invalid_token","error_description":"client not found"}`, http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"client_id": client.GetID(), "redirect_uris": client.RedirectURIs(),
				"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
				"token_endpoint_auth_method": "client_secret_basic",
			})
		})
		routerB.Put("/register/{client_id}", func(w http.ResponseWriter, r *http.Request) {
			clID := chi.URLParam(r, "client_id")
			var body struct {
				RedirectURIs []string `json:"redirect_uris"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.RedirectURIs) == 0 {
				http.Error(w, `{"error":"invalid_client_metadata","error_description":"redirect_uris required"}`, http.StatusBadRequest)
				return
			}
			if !storB.UpdateDynamicClient(clID, body.RedirectURIs) {
				http.Error(w, `{"error":"invalid_token","error_description":"client not found"}`, http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"client_id": clID, "redirect_uris": body.RedirectURIs})
		})
		routerB.Delete("/register/{client_id}", func(w http.ResponseWriter, r *http.Request) {
			clID := chi.URLParam(r, "client_id")
			if !storB.DeleteDynamicClient(clID) {
				http.Error(w, `{"error":"invalid_token","error_description":"client not found"}`, http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		routerB.Get("/.well-known/oauth-protected-resource", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(oidcmeta.OAuthProtectedResource(issuerB))
		})
		routerB.Get("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(oidcmeta.OAuthAuthorizationServer(issuerB))
		})
		routerB.Post("/oauth/token", tokenExchangeGuard(providerB))
		routerB.Get("/.well-known/openid-configuration", discoveryHandler(issuerB, providerB, storB))
		routerB.Post("/oauth/introspect", introspectionGuard(providerB, storB, providerB))
		routerB.Mount("/", providerB)

		icB := &dashboard.InstanceConfig{
			Index:        1,
			Name:         s.nameB,
			Color:        s.colorB,
			Port:         s.portB,
			Mode:         "oidc",
			Issuer:       issuerB,
			IssuerSource: issuerBSource,
			Engine:       engB,
			OIDCStor:     storB,
		}

		s.dash.Instances = []*dashboard.InstanceConfig{icA, icB}
		s.dash.RegisterInstances()

		go func() {
			srv := &http.Server{Addr: ":" + s.portB, Handler: routerB}
			s.logger.Info("OIDC IdP B listening", "port", s.portB, "issuer", issuerB)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				s.logger.Error("OIDC IdP B terminated", "error", err)
			}
		}()
		s.logger.Info("Duo mode active", "port-a", s.port, "port-b", s.portB, "name-a", s.nameA, "name-b", s.nameB)
	}

	// ── Assemble the startup banner: shared server info, then one afl-style box
	//    per active IdP (one in single mode, IdP A + IdP B in duo mode). ───────
	colorOn := isTTY(os.Stdout)
	modeLine := "SINGLE (1 IdP)"
	if s.duoMode {
		modeLine = "DUO (2 IdPs)"
	}
	var bb strings.Builder
	bb.WriteString(`
  ╔══════════════════════════════════════════════════════════════╗
  ║           MASSO - OIDC Identity Provider (IdP)              ║
  ╚══════════════════════════════════════════════════════════════╝

  ── Server ────────────────────────────────────────────────────
`)
	bb.WriteString("  Mode                :  " + modeLine + "\n")
	bb.WriteString("  Dashboard (local)   :  127.0.0.1:" + s.dashPort + " (never expose)\n")
	bb.WriteString("  Database            :  " + s.dbPath + "\n")
	bb.WriteString("  Crypto Key          :  " + keyFile + "\n\n")

	if s.duoMode {
		for _, ic := range s.dash.Instances {
			bb.WriteString(renderIdPBox(ic.Name, ic.Color, colorOn, oidcIdPLines(ic.Port, ic.Issuer, ic.IssuerSource)))
			bb.WriteString("\n")
		}
	} else {
		bb.WriteString(renderIdPBox("OIDC IdP", s.colorA, colorOn, oidcIdPLines(s.port, s.issuer, s.issuerSource)))
		bb.WriteString("\n")
	}

	bb.WriteString("  ── Configure Your Relying Party (SP) with ─────────────────────\n")
	bb.WriteString("  Client ID           :  " + clientCfg.ClientID + "\n")
	bb.WriteString("  Client Secret       :  " + clientCfg.ClientSecret + "\n")
	bb.WriteString("  Redirect URI        :  " + strings.Join(clientCfg.RedirectURIs, ", ") + "\n")
	bb.WriteString("  Scopes              :  openid profile email\n")
	bb.WriteString("  Grant Type          :  authorization_code\n")
	bb.WriteString("  Token Auth Method   :  client_secret_basic\n")
	if s.duoMode {
		bb.WriteString("  (client registration is shared by both IdPs)\n")
	}
	bb.WriteString(scimBanner)
	bb.WriteString("\n  Management Dashboard at: " + dashURL + "\n")
	banner := bb.String()

	// Graceful cleanup
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		s.killTunnels()
		os.Exit(0)
	}()

	s.serve(banner)
}

// tokenExchangeGuard wraps the OIDC provider's /oauth/token handler to reject
// token-exchange requests whose subject is an access_token before they reach
// zitadel/oidc's exchange path. masso only ever issues opaque bearer access
// tokens (never JWTs, see every client kind in storage/client.go), and that
// upstream library path unconditionally dereferences JWT claims it never got,
// panicking mid-request (recovered by net/http, but the caller gets a dead
// connection instead of a response) - see op/token_exchange.go's
// GetTokenIDAndSubjectFromToken/CreateTokenExchangeRequest.
func tokenExchangeGuard(provider http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err == nil &&
				r.PostForm.Get("grant_type") == "urn:ietf:params:oauth:grant-type:token-exchange" &&
				r.PostForm.Get("subject_token_type") == "urn:ietf:params:oauth:token-type:access_token" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(map[string]string{
					"error":             "unsupported_token_type",
					"error_description": "exchanging an access_token subject is not supported (masso issues opaque bearer access tokens, not JWTs)",
				})
				return
			}
		}
		provider.ServeHTTP(w, r)
	}
}

// discoveryHandler serves /.well-known/openid-configuration with an accurate
// code_challenge_methods_supported. zitadel/oidc's own PKCE verifier
// (op.VerifyCodeChallenge) accepts "plain" as well as "S256", but its discovery
// generation (op/discovery.go's CodeChallengeMethods) has no "plain" branch and
// only ever advertises "S256" - so a client reading discovery would wrongly
// conclude "plain" is rejected. This overrides that one field to match what
// masso actually accepts, rather than leaving metadata and reality out of sync.
func discoveryHandler(issuer string, config op.Configuration, storage op.DiscoverStorage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := op.ContextWithIssuer(r.Context(), issuer)
		disc := op.CreateDiscoveryConfig(ctx, config, storage)
		disc.CodeChallengeMethodsSupported = append(disc.CodeChallengeMethodsSupported, oidc.CodeChallengeMethodPlain)
		// registration_endpoint: RFC 7591 dynamic registration (/register) is
		// masso's own addition, not something the library's discovery generation
		// knows about, so it's always omitted here even though the separate OAuth
		// AS metadata document (oidcmeta.OAuthAuthorizationServer) already
		// correctly advertises it from the same source.
		disc.RegistrationEndpoint = oidcmeta.NewEndpoints(issuer).RegistrationEndpoint
		op.Discover(w, disc)
	}
}

// introspectionGuard adds RFC 7662 refresh-token support to /oauth/introspect.
// zitadel/oidc's own introspection path only ever resolves the submitted token as
// an opaque or JWT access token (see op.getTokenIDAndSubject) - it has no
// refresh-token branch - so introspecting a genuinely valid, unexpired refresh
// token always came back "active": false. This checks storage's own refresh-token
// map first (after authenticating the client the same way the library would);
// if the token isn't a refresh token, or the client isn't authenticated, it falls
// through unchanged, so access-token introspection behaves exactly as before.
func introspectionGuard(provider op.ClientProvider, stor *storage.Storage, next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err == nil {
				token := r.PostForm.Get("token")
				if token != "" {
					clientID, authenticated, err := op.ClientIDFromRequest(r, provider)
					if err == nil && authenticated {
						if resp, ok := stor.IntrospectRefreshToken(r.Context(), token, clientID); ok {
							w.Header().Set("Content-Type", "application/json")
							json.NewEncoder(w).Encode(resp)
							return
						}
					}
				}
			}
		}
		next.ServeHTTP(w, r)
	}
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

		// RFC 7591 §3.2.1: the registration response should reflect the client
		// metadata as understood by the server, not silently echo back whatever
		// the client sent (most callers omit grant_types/response_types entirely,
		// expecting the server's resolved defaults - echoing produced a bare
		// `null` here even though GET /register/{id} correctly showed the real
		// values DynamicWebClient() configures immediately after).
		resp := map[string]any{
			"client_id": newClientID, "client_secret": newClientSecret,
			"client_id_issued_at": time.Now().Unix(), "client_secret_expires_at": 0,
			"redirect_uris": regReq.RedirectURIs, "client_name": regReq.ClientName,
			"token_endpoint_auth_method": "client_secret_basic",
			"grant_types":                []string{"authorization_code", "refresh_token"},
			"response_types":             []string{"code"},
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
	s.dash.SAMLNodeURL = nodeAddr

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
		renderLogin(w, s.sqliteStore, r.URL.Query().Get("authRequestID"), "", "SAML", s.aName(), s.colorA, s.showAccountPicker)
	})
	s.router.Post("/login/username", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		username := r.FormValue("username")
		password := r.FormValue("password")
		authReqID := r.FormValue("authRequestID")

		user := s.sqliteStore.GetUserByUsername(username)
		if user == nil || user.Password != password {
			renderLogin(w, s.sqliteStore, authReqID, "Invalid username or password", "SAML", s.aName(), s.colorA, s.showAccountPicker)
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
		s.killTunnels()
		os.Exit(0)
	}()
	go func() {
		cmd.Wait()
		s.logger.Info("SAML engine process exited")
	}()

	// ── Duo mode: spin up a second SAML instance on portB ────────────────────
	if s.duoMode {
		icA := &dashboard.InstanceConfig{
			Index:        0,
			Name:         s.nameA,
			Color:        s.colorA,
			Port:         s.port,
			Mode:         "saml",
			Issuer:       s.issuer,
			IssuerSource: s.issuerSource,
			Engine:       s.engine,
			SAMLNodeURL:  nodeAddr,
		}

		// IdP B issuer: its own public tunnel URL when --cloudflared tunneled it,
		// otherwise localhost. Flows into SAML_ISSUER for Node engine B (metadata
		// and assertion issuer) and the reverse-proxy X-Forwarded-Proto logic.
		issuerB := s.issuerB
		issuerBSource := "cloudflared"
		if issuerB == "" {
			issuerB = fmt.Sprintf("http://localhost:%s/", s.portB)
			issuerBSource = "default"
		}
		nodeBPortInt, _ := strconv.Atoi(*nodePort)
		nodeBPort := strconv.Itoa(nodeBPortInt + 1)
		nodeBAddr := fmt.Sprintf("http://localhost:%s", nodeBPort)

		engB := interceptor.NewEngine(s.logger, "saml")

		// Instance B (index 1) loads its own persisted endpoint configs, kept
		// separate from instance A's by the instance-keyed store.
		if savedB, loadErr := s.sqliteStore.LoadEndpointConfigs(1); loadErr == nil {
			engB.Mu.Lock()
			for path, cfg := range savedB {
				if ec, ok := engB.Endpoints[path]; ok {
					ec.Mode = cfg.Mode
					ec.MockResponse = cfg.MockResponse
					ec.SAMLConfig = cfg.SAMLConfig
				}
			}
			engB.Mu.Unlock()
			s.logger.Info("Loaded persisted endpoint configs", "instance", 1, "count", len(savedB))
		}

		nodeBTarget, _ := url.Parse(nodeBAddr)
		proxyB := httputil.NewSingleHostReverseProxy(nodeBTarget)
		proxyB.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
			s.logger.Error("SAML proxy B error", "path", r.URL.Path, "error", err)
			http.Error(w, "SAML engine B unavailable", http.StatusBadGateway)
		}

		// Instance B signs with its own distinct keypair so IdP A and IdP B never
		// share a signing key (its /metadata advertises this cert too).
		certPathB := filepath.Join(engineDir, "idp-b-public-cert.pem")
		keyPathB := filepath.Join(engineDir, "idp-b-private-key.pem")
		if err := ensureSAMLCertPair(engineDir, certPathB, keyPathB, "MASSO SAML IdP B"); err != nil {
			log.Fatalf("Failed to prepare SAML IdP B certificate: %v", err)
		}
		// node runs with cwd=engineDir, so the cert/key paths it receives must be
		// absolute (certPathB/keyPathB are relative to maSSO's cwd, not node's).
		absCertB, err := filepath.Abs(certPathB)
		if err != nil {
			log.Fatalf("Failed to resolve SAML IdP B cert path: %v", err)
		}
		absKeyB, err := filepath.Abs(keyPathB)
		if err != nil {
			log.Fatalf("Failed to resolve SAML IdP B key path: %v", err)
		}

		cmdB := exec.Command("node", "server.js")
		cmdB.Dir = engineDir
		cmdB.Stdout = os.Stdout
		cmdB.Stderr = os.Stderr
		cmdB.Env = append(os.Environ(),
			"SAML_PORT="+nodeBPort,
			"SAML_ISSUER="+issuerB,
			"SAML_ACS_URL="+*acsURL,
			"SAML_AUDIENCE="+*audience,
			"GO_INTERCEPT_URL=http://localhost:"+s.portB,
			"DB_PATH="+s.dbPath,
			"SESSION_SECRET="+sessionSecret,
			"SAML_CERT_PATH="+absCertB,
			"SAML_KEY_PATH="+absKeyB,
		)
		if err := cmdB.Start(); err != nil {
			log.Fatalf("Failed to start SAML engine B: %v", err)
		}
		s.logger.Info("SAML engine B started", "pid", cmdB.Process.Pid, "node-port", nodeBPort)
		time.Sleep(2 * time.Second)

		routerB := chi.NewRouter()
		routerB.Use(engB.Middleware)
		routerB.Get("/masso-logo.png", dashboard.ServeMassoLogo)

		for _, route := range samlRoutes {
			route := route
			routerB.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
				if route == "/metadata" {
					q := r.URL.Query()
					meta := issuerB
					engB.Mu.Lock()
					if cfg, ok := engB.Endpoints["/saml/sso"]; ok && cfg.SAMLConfig != nil && cfg.SAMLConfig.IssuerID != "" {
						meta = cfg.SAMLConfig.IssuerID
					}
					engB.Mu.Unlock()
					q.Set("issuer", meta)
					r.URL.RawQuery = q.Encode()
				}
				if r.Header.Get("X-Forwarded-Host") == "" {
					r.Header.Set("X-Forwarded-Host", r.Host)
				}
				if r.Header.Get("X-Forwarded-Proto") == "" {
					if r.TLS != nil || strings.HasPrefix(strings.ToLower(issuerB), "https:") {
						r.Header.Set("X-Forwarded-Proto", "https")
					} else {
						r.Header.Set("X-Forwarded-Proto", "http")
					}
				}
				proxyB.ServeHTTP(w, r)
			})
		}

		routerB.Get("/login/username", func(w http.ResponseWriter, r *http.Request) {
			renderLogin(w, s.sqliteStore, r.URL.Query().Get("authRequestID"), "", "SAML", s.nameB, s.colorB, s.showAccountPicker)
		})
		routerB.Post("/login/username", func(w http.ResponseWriter, r *http.Request) {
			r.ParseForm()
			user := s.sqliteStore.GetUserByUsername(r.FormValue("username"))
			if user == nil || user.Password != r.FormValue("password") {
				renderLogin(w, s.sqliteStore, r.FormValue("authRequestID"), "Invalid username or password", "SAML", s.nameB, s.colorB, s.showAccountPicker)
				return
			}
			userJSON, _ := json.Marshal(user)
			samlConfigJSON := ""
			engB.Mu.Lock()
			if eng, ok := engB.Endpoints["/saml/sso"]; ok && eng.SAMLConfig != nil {
				if b, err := json.Marshal(eng.SAMLConfig); err == nil {
					samlConfigJSON = string(b)
				}
			}
			engB.Mu.Unlock()
			redirectURL := fmt.Sprintf("/signin?authRequestID=%s&userJSON=%s&samlConfigJSON=%s",
				url.QueryEscape(r.FormValue("authRequestID")),
				url.QueryEscape(string(userJSON)),
				url.QueryEscape(samlConfigJSON))
			http.Redirect(w, r, redirectURL, http.StatusFound)
		})

		routerB.Get("/internal/users/{username}", func(w http.ResponseWriter, r *http.Request) {
			user := s.sqliteStore.GetUserByUsername(chi.URLParam(r, "username"))
			if user == nil {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(user)
		})

		routerB.Post("/internal/intercept-before-sign", func(w http.ResponseWriter, r *http.Request) {
			var payload struct {
				RequestID string `json:"request_id"`
				XML       string `json:"xml"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			engB.Mu.Lock()
			cfg := engB.Endpoints["/saml/sso"]
			mode := "passthrough"
			if cfg != nil {
				mode = cfg.Mode
			}
			engB.Mu.Unlock()
			if mode != "intercept" {
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(map[string]string{"xml": payload.XML})
				return
			}
			start := time.Now()
			entryID := fmt.Sprintf("saml-b-%d", time.Now().UnixNano())
			pending := &interceptor.PendingRequest{
				ID: entryID, Path: "/saml/sso (before-sign)", Method: "SAML",
				OrigReq: payload.XML, OrigResp: payload.XML, RespReady: make(chan []byte),
			}
			engB.Mu.Lock()
			engB.Pending[pending.ID] = pending
			engB.Mu.Unlock()
			select {
			case engB.WsChan <- pending:
			default:
			}
			s.logger.Info("SAML B before-sign intercepted, waiting for release", "id", entryID)
			modifiedXML := <-pending.RespReady
			engB.Mu.Lock()
			delete(engB.Pending, pending.ID)
			engB.Mu.Unlock()
			engB.AppendFlow(&interceptor.FlowEntry{
				ID: entryID, Timestamp: start.Format(time.RFC3339),
				Method: "SAML", Path: "/saml/sso (before-sign)", Mode: "intercept",
				Status: 200, DurationMs: time.Since(start).Milliseconds(),
				RawReq: payload.XML, RawResp: string(modifiedXML),
			})
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{"xml": string(modifiedXML)})
		})

		icB := &dashboard.InstanceConfig{
			Index:        1,
			Name:         s.nameB,
			Color:        s.colorB,
			Port:         s.portB,
			Mode:         "saml",
			Issuer:       issuerB,
			IssuerSource: issuerBSource,
			Engine:       engB,
			SAMLNodeURL:  nodeBAddr,
		}

		s.dash.Instances = []*dashboard.InstanceConfig{icA, icB}
		s.dash.RegisterInstances()

		go func() {
			srv := &http.Server{Addr: ":" + s.portB, Handler: routerB}
			s.logger.Info("SAML IdP B listening", "port", s.portB, "issuer", issuerB)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				s.logger.Error("SAML IdP B terminated", "error", err)
			}
		}()
		go func() {
			sigCh := make(chan os.Signal, 1)
			signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
			<-sigCh
			if cmdB.Process != nil {
				cmdB.Process.Kill()
			}
		}()
		go func() { cmdB.Wait(); s.logger.Info("SAML engine B process exited") }()
		s.logger.Info("Duo mode active", "port-a", s.port, "port-b", s.portB, "name-a", s.nameA, "name-b", s.nameB)
	}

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

	// ── Assemble the startup banner: shared server info, one afl-style box per
	//    active IdP (IdP A + IdP B in duo mode), then shared SP config. ────────
	colorOn := isTTY(os.Stdout)
	modeLine := "SINGLE (1 IdP)"
	if s.duoMode {
		modeLine = "DUO (2 IdPs)"
	}
	var bb strings.Builder
	bb.WriteString(`
  ╔══════════════════════════════════════════════════════════════╗
  ║          MASSO - SAML 2.0 Identity Provider (IdP)           ║
  ╚══════════════════════════════════════════════════════════════╝

  ── Server ────────────────────────────────────────────────────
`)
	bb.WriteString("  Mode                :  " + modeLine + "\n")
	bb.WriteString("  Dashboard (local)   :  127.0.0.1:" + s.dashPort + " (never expose)\n")
	bb.WriteString("  Database            :  " + s.dbPath + "\n\n")

	if s.duoMode {
		// IdP B signs with its own keypair (see the duo block above); its cert
		// path is deterministic from engineDir, matching certPathB there.
		absCertB, _ := filepath.Abs(filepath.Join(engineDir, "idp-b-public-cert.pem"))
		certByIndex := []string{absCert, absCertB}
		for _, ic := range s.dash.Instances {
			cert := ""
			if ic.Index >= 0 && ic.Index < len(certByIndex) {
				cert = certByIndex[ic.Index]
			}
			bb.WriteString(renderIdPBox(ic.Name, ic.Color, colorOn, samlIdPLines(ic.Port, ic.Issuer, ic.IssuerSource, cert)))
			bb.WriteString("\n")
		}
	} else {
		bb.WriteString(renderIdPBox("SAML IdP", s.colorA, colorOn, samlIdPLines(s.port, s.issuer, s.issuerSource, absCert)))
		bb.WriteString("\n")
	}

	bb.WriteString("  ── Configure Your Service Provider (SP) with ──────────────────\n")
	bb.WriteString("  NameID Format       :  urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\n")
	bb.WriteString("  Binding             :  urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\n")
	bb.WriteString("  SP ACS URL (config) :  " + *acsURL + "\n")
	bb.WriteString("  SP Audience (config):  " + *audience + "\n")
	if s.duoMode {
		bb.WriteString("  (both IdPs share this ACS/audience and the user database)\n")
	}
	bb.WriteString(scimBannerSAML)
	bb.WriteString(`
  ── Default Test Users ─────────────────────────────────────────
  Username            :  testing@example.com  /  Password: verysecure
  Username            :  demo@example.com     /  Password: verysecure
`)
	bb.WriteString("  Management Dashboard at: " + dashURL + "\n")
	s.serve(bb.String())
}
