// Package web is the local admin interface: connections, environments, scopes and the audit log. It
// listens on localhost only and answers only requests whose Host is localhost.
package web

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"image/png"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/augusto/datasource-proxy/internal/skills"
	"github.com/augusto/datasource-proxy/internal/store"
	"github.com/augusto/datasource-proxy/internal/unlock"
)

//go:embed templates/*.html
var templatesFS embed.FS

//go:embed static
var staticFS embed.FS

const (
	sessionCookie   = "dsp_session"
	sessionLifetime = 12 * time.Hour
	adminHashKey    = "admin_password_hash"
)

// Hooks lets the server react to configuration changes without the web package knowing the datasources.
type Hooks struct {
	ConnectionChanged func(id int64)
	TestConnection    func(ctx context.Context, c store.Connection) error
	// ListObjects lists the tables or collections of a connection, for the environment form.
	ListObjects func(ctx context.Context, c store.Connection) ([]string, error)
	MCPToken    func() string
	MCPURL      string
}

// cliHeader marks a request from the dsp command line. A browser cannot send it cross-origin without a
// CORS preflight, which this server never grants, so it stands in for the Origin check on /api.
const cliHeader = "X-DSP-CLI"

type Server struct {
	store    *store.Store
	unlock   *unlock.Manager
	hooks    Hooks
	tmpl     *template.Template
	mu       sync.Mutex
	sessions map[string]time.Time
}

func New(s *store.Store, u *unlock.Manager, hooks Hooks) (*Server, error) {
	tmpl, err := template.New("").Funcs(template.FuncMap{
		"hasSource":       hasSource,
		"sourceMode":      sourceMode,
		"allObjects":      allObjects,
		"objectRows":      objectRows,
		"sourceProtected": sourceProtected,
		"mongoURI":        store.MongoURI,
	}).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return &Server{store: s, unlock: u, hooks: hooks, tmpl: tmpl, sessions: map[string]time.Time{}}, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.FileServerFS(staticFS))
	mux.HandleFunc("GET /setup", s.setupForm)
	mux.HandleFunc("POST /setup", s.setup)
	mux.HandleFunc("GET /login", s.loginForm)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /logout", s.logout)

	mux.Handle("GET /{$}", s.auth(s.dashboard))
	mux.Handle("GET /connections/new", s.auth(s.connectionForm))
	mux.Handle("GET /connections/{id}", s.auth(s.connectionForm))
	mux.Handle("POST /connections", s.auth(s.saveConnection))
	mux.Handle("POST /connections/{id}/delete", s.auth(s.deleteConnection))
	mux.Handle("POST /connections/{id}/test", s.auth(s.testConnection))
	mux.Handle("GET /environments/new", s.auth(s.environmentForm))
	mux.Handle("GET /environments/{id}", s.auth(s.environmentForm))
	mux.Handle("POST /environments", s.auth(s.saveEnvironment))
	mux.Handle("POST /environments/{id}/delete", s.auth(s.deleteEnvironment))
	mux.Handle("GET /audit", s.auth(s.auditLog))
	mux.Handle("GET /skills", s.auth(s.skillsPage))
	mux.Handle("POST /skills", s.auth(s.saveSkillsDir))

	mux.Handle("GET /2fa", s.authAllowing2FASetup(s.twoFactorForm))
	mux.Handle("GET /2fa/qr.png", s.authAllowing2FASetup(s.twoFactorQR))
	mux.Handle("POST /2fa", s.authAllowing2FASetup(s.twoFactorConfirm))
	mux.Handle("GET /unlock", s.auth(s.unlockForm))
	mux.Handle("POST /unlock", s.auth(s.unlockSubmit))
	mux.Handle("POST /sessions/{env}/lock", s.auth(s.lockSession))

	mux.HandleFunc("POST /api/unlock", s.apiUnlock)
	mux.HandleFunc("POST /api/lock", s.apiLock)
	mux.HandleFunc("GET /api/sessions", s.apiSessions)
	return localOnly(mux)
}

// localOnly refuses any request whose Host is not localhost (DNS rebinding) and any cross-origin POST.
func localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLocalHost(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if r.Header.Get(cliHeader) != "1" || r.Header.Get("Origin") != "" {
				http.Error(w, "the API only answers the dsp command line", http.StatusForbidden)
				return
			}
		} else if r.Method == http.MethodPost && !sameOrigin(r) {
			http.Error(w, "cross-origin request", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
		// same-origin, not no-referrer: with no-referrer browsers send "Origin: null" on their own forms.
		w.Header().Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

// sameOrigin tells a POST from this site's own pages. Browsers send Sec-Fetch-Site, which a page
// cannot forge; without it (an older browser) the Origin must name this host.
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin" || site == "none"
	}
	u, err := url.Parse(r.Header.Get("Origin"))
	return err == nil && u.Host != "" && u.Host == r.Host
}

func isLocalHost(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// --- sessions ---

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Server) hasAdmin(ctx context.Context) bool {
	_, err := s.store.Setting(ctx, adminHashKey)
	return err == nil
}

// auth requires a logged in admin with 2FA configured: until it is, every page leads to the 2FA setup.
func (s *Server) auth(h http.HandlerFunc) http.Handler {
	return s.requireLogin(func(w http.ResponseWriter, r *http.Request) {
		if !s.unlock.Enrolled(r.Context()) {
			http.Redirect(w, r, "/2fa", http.StatusSeeOther)
			return
		}
		h(w, r)
	})
}

// authAllowing2FASetup requires a logged in admin only, so the 2FA setup itself is reachable.
func (s *Server) authAllowing2FASetup(h http.HandlerFunc) http.Handler { return s.requireLogin(h) }

func (s *Server) requireLogin(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.hasAdmin(r.Context()) {
			http.Redirect(w, r, "/setup", http.StatusSeeOther)
			return
		}
		c, err := r.Cookie(sessionCookie)
		if err == nil {
			s.mu.Lock()
			expires, ok := s.sessions[c.Value]
			s.mu.Unlock()
			if ok && time.Now().Before(expires) {
				h(w, r)
				return
			}
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	})
}

func (s *Server) startSession(w http.ResponseWriter) {
	token := randomToken()
	s.mu.Lock()
	s.sessions[token] = time.Now().Add(sessionLifetime)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionLifetime.Seconds())})
}

// --- rendering ---

type page struct {
	Title string
	Error string
	Flash string
	Data  any
}

func (s *Server) render(w http.ResponseWriter, name string, p page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, name, p); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

// --- setup and login ---

func (s *Server) setupForm(w http.ResponseWriter, r *http.Request) {
	if s.hasAdmin(r.Context()) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.render(w, "setup.html", page{Title: "Configuração inicial"})
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	if s.hasAdmin(r.Context()) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	pw, confirm := r.FormValue("password"), r.FormValue("confirm")
	if len(pw) < 12 {
		s.render(w, "setup.html", page{Title: "Configuração inicial", Error: "A senha precisa ter pelo menos 12 caracteres."})
		return
	}
	if pw != confirm {
		s.render(w, "setup.html", page{Title: "Configuração inicial", Error: "As senhas não conferem."})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil || s.store.SetSetting(r.Context(), adminHashKey, hash) != nil {
		s.render(w, "setup.html", page{Title: "Configuração inicial", Error: "Não foi possível salvar a senha."})
		return
	}
	s.startSession(w)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) loginForm(w http.ResponseWriter, r *http.Request) {
	if !s.hasAdmin(r.Context()) {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	s.render(w, "login.html", page{Title: "Entrar", Data: s.unlock.Enrolled(r.Context())})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	enrolled := s.unlock.Enrolled(r.Context())
	hash, err := s.store.Setting(r.Context(), adminHashKey)
	if err != nil || bcrypt.CompareHashAndPassword(hash, []byte(r.FormValue("password"))) != nil {
		time.Sleep(time.Second)
		s.render(w, "login.html", page{Title: "Entrar", Error: "Senha ou código incorretos.", Data: enrolled})
		return
	}
	if enrolled {
		if err := s.unlock.Verify(r.Context(), strings.TrimSpace(r.FormValue("code"))); err != nil {
			time.Sleep(time.Second)
			s.render(w, "login.html", page{Title: "Entrar", Error: codeError(err), Data: enrolled})
			return
		}
	}
	s.startSession(w)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --- dashboard ---

type dashboardData struct {
	Connections  []store.Connection
	Environments []store.Environment
	Sessions     []unlock.Session
	MCPURL       string
	MCPToken     string
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	conns, err := s.store.Connections(r.Context())
	if err != nil {
		s.render(w, "dashboard.html", page{Title: "Painel", Error: err.Error()})
		return
	}
	envs, err := s.store.Environments(r.Context())
	if err != nil {
		s.render(w, "dashboard.html", page{Title: "Painel", Error: err.Error()})
		return
	}
	s.render(w, "dashboard.html", page{Title: "Painel", Flash: r.URL.Query().Get("ok"), Data: dashboardData{
		Connections: conns, Environments: envs, Sessions: s.unlock.Sessions(), MCPURL: s.hooks.MCPURL, MCPToken: s.hooks.MCPToken(),
	}})
}

// --- connections ---

func pathID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id
}

func (s *Server) connectionForm(w http.ResponseWriter, r *http.Request) {
	c := store.Connection{Kind: store.KindMySQL, Port: 3306, TLS: store.TLSVerify}
	if id := pathID(r); id != 0 {
		var err error
		if c, err = s.store.Connection(r.Context(), id); err != nil {
			http.NotFound(w, r)
			return
		}
	}
	s.render(w, "connection.html", page{Title: "Conexão", Flash: r.URL.Query().Get("ok"), Error: r.URL.Query().Get("err"), Data: c})
}

func (s *Server) saveConnection(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	port, _ := strconv.Atoi(r.FormValue("port"))
	c := store.Connection{
		ID: id, Name: strings.TrimSpace(r.FormValue("name")), Kind: store.Kind(r.FormValue("kind")),
		Host: strings.TrimSpace(r.FormValue("host")), Port: port, Username: strings.TrimSpace(r.FormValue("username")),
		Database: strings.TrimSpace(r.FormValue("database")), TLS: r.FormValue("tls"),
		Options: strings.TrimSpace(r.FormValue("options")),
	}
	secretField := "password"
	switch c.Kind {
	case store.KindMySQL:
		if c.Port == 0 {
			c.Port = 3306
		}
	case store.KindQdrant:
		// Qdrant has no user or database: host, port and the API key as the secret.
		secretField, c.Username, c.Database, c.Options = "api_key", "", "", ""
		if c.Port == 0 {
			c.Port = 6333
		}
	}
	var password *string
	if pw := r.FormValue(secretField); pw != "" {
		password = &pw
	}
	if c.Kind == store.KindMongoDB {
		// MongoDB takes the connection string as Compass shows it; its password, if any, is the secret.
		var err error
		if c, password, err = store.ParseMongoURI(c, r.FormValue("uri")); err != nil {
			s.render(w, "connection.html", page{Title: "Conexão", Error: err.Error(), Data: store.Connection{ID: id, Name: c.Name, Kind: c.Kind}})
			return
		}
	}
	saved, err := s.store.SaveConnection(r.Context(), c, password)
	if err != nil {
		s.render(w, "connection.html", page{Title: "Conexão", Error: err.Error(), Data: c})
		return
	}
	if s.hooks.ConnectionChanged != nil {
		s.hooks.ConnectionChanged(saved)
	}
	http.Redirect(w, r, "/connections/"+strconv.FormatInt(saved, 10)+"?ok=Conexão+salva", http.StatusSeeOther)
}

func (s *Server) deleteConnection(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	if err := s.store.DeleteConnection(r.Context(), id); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if s.hooks.ConnectionChanged != nil {
		s.hooks.ConnectionChanged(id)
	}
	http.Redirect(w, r, "/?ok=Conexão+removida", http.StatusSeeOther)
}

func (s *Server) testConnection(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	c, err := s.store.Connection(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	target := "/connections/" + strconv.FormatInt(id, 10)
	if s.hooks.TestConnection == nil {
		http.Redirect(w, r, target+"?err="+url.QueryEscape("Teste indisponível para este tipo."), http.StatusSeeOther)
		return
	}
	if err := s.hooks.TestConnection(r.Context(), c); err != nil {
		http.Redirect(w, r, target+"?err="+url.QueryEscape("Falhou: "+err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, target+"?ok=Conexão+OK", http.StatusSeeOther)
}

// --- environments ---

type environmentData struct {
	Environment store.Environment
	Connections []connectionObjects
}

// connectionObjects is a connection with the tables or collections it has, for the picker.
type connectionObjects struct {
	store.Connection
	Available []string
	ListError string
}

// environmentConnections lists every connection with its objects, read in parallel so one slow
// datasource does not add up with the others.
func (s *Server) environmentConnections(ctx context.Context) ([]connectionObjects, error) {
	conns, err := s.store.Connections(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]connectionObjects, len(conns))
	var wg sync.WaitGroup
	for i, c := range conns {
		out[i].Connection = c
		if s.hooks.ListObjects == nil {
			continue
		}
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			names, err := s.hooks.ListObjects(ctx, c)
			if err != nil {
				out[i].ListError = err.Error()
				return
			}
			sort.Strings(names)
			out[i].Available = names
		})
	}
	wg.Wait()
	return out, nil
}

func (s *Server) environmentForm(w http.ResponseWriter, r *http.Request) {
	var env store.Environment
	if id := pathID(r); id != 0 {
		var err error
		if env, err = s.store.Environment(r.Context(), id); err != nil {
			http.NotFound(w, r)
			return
		}
	}
	conns, err := s.environmentConnections(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.render(w, "environment.html", page{Title: "Ambiente", Flash: r.URL.Query().Get("ok"), Data: environmentData{Environment: env, Connections: conns}})
}

func (s *Server) saveEnvironment(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	maxRows, _ := strconv.Atoi(r.FormValue("max_affected_rows"))
	env := store.Environment{ID: id, Name: strings.TrimSpace(r.FormValue("name")), Description: strings.TrimSpace(r.FormValue("description")), MaxAffectedRows: maxRows}
	for _, raw := range r.Form["source"] {
		connID, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			continue
		}
		key := strconv.FormatInt(connID, 10)
		env.Sources = append(env.Sources, store.EnvSource{
			ConnectionID: connID,
			Mode:         store.Mode(r.FormValue("mode_" + key)),
			Objects:      pickedForm(r.FormValue("all_"+key) != "", r.Form["objects_"+key]),
			Protected:    parseLines(r.FormValue("protected_" + key)),
		})
	}
	saved, err := s.store.SaveEnvironment(r.Context(), env)
	if err != nil {
		conns, _ := s.environmentConnections(r.Context())
		s.render(w, "environment.html", page{Title: "Ambiente", Error: err.Error(), Data: environmentData{Environment: env, Connections: conns}})
		return
	}
	http.Redirect(w, r, "/environments/"+strconv.FormatInt(saved, 10)+"?ok=Ambiente+salvo", http.StatusSeeOther)
}

func (s *Server) deleteEnvironment(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteEnvironment(r.Context(), pathID(r)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/?ok=Ambiente+removido", http.StatusSeeOther)
}

// pickedForm reads the objects of a source: "*" when every one is allowed, else the picked names.
func pickedForm(all bool, names []string) []store.EnvObject {
	if all {
		return []store.EnvObject{{Name: "*"}}
	}
	var out []store.EnvObject
	seen := map[string]bool{}
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" || name == "*" || seen[strings.ToLower(name)] {
			continue
		}
		seen[strings.ToLower(name)] = true
		out = append(out, store.EnvObject{Name: name})
	}
	return out
}

// parseLines reads one value per line, blank lines and repeats skipped.
func parseLines(text string) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
	}
	return out
}

func sourceProtected(e store.Environment, connID int64) string {
	s, _ := findSource(e, connID)
	return strings.Join(s.Protected, "\n")
}

func findSource(e store.Environment, connID int64) (store.EnvSource, bool) {
	for _, s := range e.Sources {
		if s.ConnectionID == connID {
			return s, true
		}
	}
	return store.EnvSource{}, false
}

func hasSource(e store.Environment, connID int64) bool { _, ok := findSource(e, connID); return ok }

func sourceMode(e store.Environment, connID int64) string {
	if s, ok := findSource(e, connID); ok {
		return string(s.Mode)
	}
	return string(store.ModeRead)
}

// allObjects reports whether the source allows every table or collection.
func allObjects(e store.Environment, connID int64) bool {
	s, _ := findSource(e, connID)
	for _, o := range s.Objects {
		if o.Name == "*" {
			return true
		}
	}
	return false
}

// objectRow is one table or collection in the picker of a source.
type objectRow struct {
	Name    string
	Checked bool
}

// objectRows lists what the datasource has, plus any picked object it no longer lists (or every
// picked one when the listing failed), so a save never drops a choice the user cannot see.
func objectRows(e store.Environment, c connectionObjects) []objectRow {
	src, _ := findSource(e, c.ID)
	picked := map[string]bool{}
	for _, o := range src.Objects {
		if o.Name != "*" {
			picked[strings.ToLower(o.Name)] = true
		}
	}
	seen := map[string]bool{}
	var rows []objectRow
	for _, name := range c.Available {
		seen[strings.ToLower(name)] = true
		rows = append(rows, objectRow{Name: name, Checked: picked[strings.ToLower(name)]})
	}
	for _, o := range src.Objects {
		if o.Name != "*" && !seen[strings.ToLower(o.Name)] {
			rows = append(rows, objectRow{Name: o.Name, Checked: true})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return strings.ToLower(rows[i].Name) < strings.ToLower(rows[j].Name) })
	return rows
}

// --- audit ---

func (s *Server) auditLog(w http.ResponseWriter, r *http.Request) {
	entries, err := s.store.AuditLog(r.Context(), 300)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.render(w, "audit.html", page{Title: "Auditoria", Data: entries})
}

// --- 2FA ---

func codeError(err error) string {
	switch {
	case errors.Is(err, unlock.ErrLockedOut):
		return "Muitos códigos errados. Espere alguns minutos."
	case errors.Is(err, unlock.ErrNotEnrolled):
		return "O 2FA ainda não foi configurado."
	default:
		return "Código inválido ou já usado."
	}
}

type twoFactorData struct {
	Enrolled bool
	Secret   string
}

func (s *Server) twoFactorForm(w http.ResponseWriter, r *http.Request) {
	if s.unlock.Enrolled(r.Context()) {
		s.render(w, "twofactor.html", page{Title: "2FA", Data: twoFactorData{Enrolled: true}})
		return
	}
	key, err := s.unlock.BeginEnrollment(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.render(w, "twofactor.html", page{Title: "Configurar 2FA", Data: twoFactorData{Secret: key.Secret()}})
}

func (s *Server) twoFactorQR(w http.ResponseWriter, r *http.Request) {
	if s.unlock.Enrolled(r.Context()) {
		http.NotFound(w, r)
		return
	}
	key, err := s.unlock.BeginEnrollment(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	img, err := key.Image(240, 240)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_ = png.Encode(w, img)
}

func (s *Server) twoFactorConfirm(w http.ResponseWriter, r *http.Request) {
	if s.unlock.Enrolled(r.Context()) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if err := s.unlock.ConfirmEnrollment(r.Context(), strings.TrimSpace(r.FormValue("code"))); err != nil {
		key, _ := s.unlock.BeginEnrollment(r.Context())
		secret := ""
		if key != nil {
			secret = key.Secret()
		}
		s.render(w, "twofactor.html", page{Title: "Configurar 2FA", Error: "Código inválido. Confira o relógio do celular e tente de novo.", Data: twoFactorData{Secret: secret}})
		return
	}
	http.Redirect(w, r, "/?ok=2FA+configurado", http.StatusSeeOther)
}

// --- write sessions ---

type unlockData struct {
	Environments []store.Environment
	Selected     string
}

func (s *Server) unlockForm(w http.ResponseWriter, r *http.Request) {
	envs, err := s.store.Environments(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.render(w, "unlock.html", page{Title: "Liberar escrita", Data: unlockData{Environments: envs, Selected: r.URL.Query().Get("env")}})
}

func (s *Server) unlockSubmit(w http.ResponseWriter, r *http.Request) {
	env := r.FormValue("environment")
	session, err := s.unlock.Unlock(r.Context(), env, strings.TrimSpace(r.FormValue("code")))
	if err != nil {
		envs, _ := s.store.Environments(r.Context())
		s.render(w, "unlock.html", page{Title: "Liberar escrita", Error: codeError(err), Data: unlockData{Environments: envs, Selected: env}})
		return
	}
	http.Redirect(w, r, "/?ok="+url.QueryEscape("Escrita liberada em "+env+" até "+session.Expires.Local().Format("15:04")), http.StatusSeeOther)
}

func (s *Server) lockSession(w http.ResponseWriter, r *http.Request) {
	s.unlock.Lock(r.PathValue("env"))
	http.Redirect(w, r, "/?ok=Sessão+encerrada", http.StatusSeeOther)
}

// --- API for the dsp command line ---

type apiRequest struct {
	Environment string `json:"environment"`
	Code        string `json:"code"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) apiUnlock(w http.ResponseWriter, r *http.Request) {
	var req apiRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	session, err := s.unlock.Unlock(r.Context(), req.Environment, strings.TrimSpace(req.Code))
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, unlock.ErrLockedOut) {
			status = http.StatusTooManyRequests
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, session)
}

func (s *Server) apiLock(w http.ResponseWriter, r *http.Request) {
	var req apiRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	s.unlock.Lock(req.Environment)
	writeJSON(w, http.StatusOK, map[string]string{"locked": req.Environment})
}

func (s *Server) apiSessions(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.unlock.Sessions())
}

// --- skills ---

// skillsDirKey mirrors gateway.SkillsDirKey; the web package does not import the gateway.
const skillsDirKey = "skills_dir"

type skillRow struct {
	Skill  skills.Skill
	Status string
	Active bool
}

type skillsData struct {
	Dir      string
	Skills   []skillRow
	Problems []skills.Problem
}

// skillStatus explains whether a skill reaches the LLM: only when its environment has a source of the
// same kind (and database, when named) whose scope exposes the object.
func skillStatus(sk skills.Skill, envs []store.Environment) (string, bool) {
	for _, e := range envs {
		if e.Name != sk.Environment {
			continue
		}
		sourceFound := false
		for _, src := range e.Sources {
			if !sk.Matches(e.Name, src.Kind, src.Database, sk.Collection) {
				continue
			}
			sourceFound = true
			for _, o := range src.Objects {
				if o.Name == "*" || strings.EqualFold(o.Name, sk.Collection) {
					return "ativa em " + src.Connection, true
				}
			}
		}
		if sourceFound {
			return "fora do escopo: libere " + sk.Collection + " no ambiente para a LLM ver esta skill", false
		}
		return "o ambiente não tem fonte " + string(sk.Kind) + " com esse banco", false
	}
	return "o ambiente " + sk.Environment + " não existe", false
}

func (s *Server) skillsPage(w http.ResponseWriter, r *http.Request) {
	s.renderSkills(w, r, page{Title: "Skills", Flash: r.URL.Query().Get("ok")})
}

func (s *Server) renderSkills(w http.ResponseWriter, r *http.Request, p page) {
	data := skillsData{}
	if dir, err := s.store.Setting(r.Context(), skillsDirKey); err == nil {
		data.Dir = string(dir)
	}
	envs, err := s.store.Environments(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	loaded, problems := skills.Load(data.Dir)
	data.Problems = problems
	for _, sk := range loaded {
		status, active := skillStatus(sk, envs)
		data.Skills = append(data.Skills, skillRow{Skill: sk, Status: status, Active: active})
	}
	p.Data = data
	s.render(w, "skills.html", p)
}

func (s *Server) saveSkillsDir(w http.ResponseWriter, r *http.Request) {
	dir := strings.TrimSpace(r.FormValue("dir"))
	if dir == "" {
		if err := s.store.DeleteSetting(r.Context(), skillsDirKey); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/skills?ok=Pasta+de+skills+removida", http.StatusSeeOther)
		return
	}
	if err := skills.Validate(dir); err != nil {
		s.renderSkills(w, r, page{Title: "Skills", Error: "Pasta inválida: " + err.Error()})
		return
	}
	if err := s.store.SetSetting(r.Context(), skillsDirKey, []byte(dir)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/skills?ok=Pasta+de+skills+salva", http.StatusSeeOther)
}
