// Package web is the local admin interface: connections, environments, scopes and the audit log. It
// listens on localhost only and answers only requests whose Host is localhost.
package web

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"errors"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/augusto/datasource-proxy/internal/store"
)

//go:embed templates/*.html
var templatesFS embed.FS

const (
	sessionCookie   = "dsp_session"
	sessionLifetime = 12 * time.Hour
	adminHashKey    = "admin_password_hash"
)

// Hooks lets the server react to configuration changes without the web package knowing the datasources.
type Hooks struct {
	ConnectionChanged func(id int64)
	TestConnection    func(ctx context.Context, c store.Connection) error
	MCPToken          func() string
	MCPURL            string
}

type Server struct {
	store    *store.Store
	hooks    Hooks
	tmpl     *template.Template
	mu       sync.Mutex
	sessions map[string]time.Time
}

func New(s *store.Store, hooks Hooks) (*Server, error) {
	tmpl, err := template.New("").Funcs(template.FuncMap{
		"objectsText": objectsText,
		"hasSource":   hasSource,
		"sourceMode":  sourceMode,
		"sourceObjs":  sourceObjects,
	}).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return &Server{store: s, hooks: hooks, tmpl: tmpl, sessions: map[string]time.Time{}}, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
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
	return localOnly(mux)
}

// localOnly refuses any request whose Host is not localhost (DNS rebinding) and any cross-origin POST.
func localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLocalHost(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost {
			origin := r.Header.Get("Origin")
			if origin == "" {
				http.Error(w, "missing origin", http.StatusForbidden)
				return
			}
			u, err := url.Parse(origin)
			if err != nil || u.Host != r.Host {
				http.Error(w, "cross-origin request", http.StatusForbidden)
				return
			}
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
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

func (s *Server) auth(h http.HandlerFunc) http.Handler {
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
	s.render(w, "login.html", page{Title: "Entrar"})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	hash, err := s.store.Setting(r.Context(), adminHashKey)
	if err != nil || bcrypt.CompareHashAndPassword(hash, []byte(r.FormValue("password"))) != nil {
		time.Sleep(time.Second)
		s.render(w, "login.html", page{Title: "Entrar", Error: "Senha incorreta."})
		return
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
		Connections: conns, Environments: envs, MCPURL: s.hooks.MCPURL, MCPToken: s.hooks.MCPToken(),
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
	}
	var password *string
	if pw := r.FormValue("password"); pw != "" {
		password = &pw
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
	Connections []store.Connection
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
	conns, err := s.store.Connections(r.Context())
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
	env := store.Environment{ID: id, Name: strings.TrimSpace(r.FormValue("name")), Description: strings.TrimSpace(r.FormValue("description"))}
	for _, raw := range r.Form["source"] {
		connID, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			continue
		}
		key := strconv.FormatInt(connID, 10)
		env.Sources = append(env.Sources, store.EnvSource{
			ConnectionID: connID,
			Mode:         store.Mode(r.FormValue("mode_" + key)),
			Objects:      parseObjects(r.FormValue("objects_" + key)),
		})
	}
	saved, err := s.store.SaveEnvironment(r.Context(), env)
	if err != nil {
		conns, _ := s.store.Connections(r.Context())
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

// parseObjects reads one object per line as "name: how to use it". Blank lines are skipped.
func parseObjects(text string) []store.EnvObject {
	var out []store.EnvObject
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, desc, _ := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if name == "" || seen[strings.ToLower(name)] {
			continue
		}
		seen[strings.ToLower(name)] = true
		out = append(out, store.EnvObject{Name: name, Description: strings.TrimSpace(desc)})
	}
	return out
}

func objectsText(objs []store.EnvObject) string {
	lines := make([]string, 0, len(objs))
	for _, o := range objs {
		if o.Description == "" {
			lines = append(lines, o.Name)
		} else {
			lines = append(lines, o.Name+": "+o.Description)
		}
	}
	return strings.Join(lines, "\n")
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

func sourceObjects(e store.Environment, connID int64) string {
	s, _ := findSource(e, connID)
	return objectsText(s.Objects)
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
