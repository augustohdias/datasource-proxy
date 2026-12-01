package web

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/augusto/datasource-proxy/internal/store"
	"github.com/augusto/datasource-proxy/internal/vault"
)

func newTestServer(t *testing.T) (http.Handler, *store.Store) {
	t.Helper()
	v, _ := vault.New(bytes.Repeat([]byte{1}, 32))
	st, err := store.Open(filepath.Join(t.TempDir(), "dsp.db"), v)
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	s, err := New(st, Hooks{MCPToken: func() string { return "tok" }, MCPURL: "http://127.0.0.1:7878/mcp"})
	require.NoError(t, err)
	return s.Handler(), st
}

func post(h http.Handler, path string, form url.Values, cookie *http.Cookie, origin string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7878"+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func sessionFrom(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			return c
		}
	}
	return nil
}

func TestWeb_RefusesForeignHost(t *testing.T) {
	h, _ := newTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "http://evil.example/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code)
}

func TestWeb_RefusesCrossOriginPost(t *testing.T) {
	h, _ := newTestServer(t)
	form := url.Values{"password": {"a-long-enough-password"}, "confirm": {"a-long-enough-password"}}

	assert.Equal(t, http.StatusForbidden, post(h, "/setup", form, nil, "http://evil.example").Code)
	assert.Equal(t, http.StatusForbidden, post(h, "/setup", form, nil, "").Code)
}

func TestWeb_SetupLoginAndProtectedPages(t *testing.T) {
	h, _ := newTestServer(t)
	origin := "http://127.0.0.1:7878"

	req := httptest.NewRequest(http.MethodGet, origin+"/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, "/setup", rec.Header().Get("Location"), "no admin yet")

	rec = post(h, "/setup", url.Values{"password": {"short"}, "confirm": {"short"}}, nil, origin)
	assert.Contains(t, rec.Body.String(), "12 caracteres")

	rec = post(h, "/setup", url.Values{"password": {"a-long-enough-password"}, "confirm": {"a-long-enough-password"}}, nil, origin)
	require.Equal(t, http.StatusSeeOther, rec.Code)
	require.NotNil(t, sessionFrom(rec))

	rec = post(h, "/login", url.Values{"password": {"wrong-password-here"}}, nil, origin)
	assert.Nil(t, sessionFrom(rec))
	assert.Contains(t, rec.Body.String(), "Senha incorreta")

	rec = post(h, "/login", url.Values{"password": {"a-long-enough-password"}}, nil, origin)
	session := sessionFrom(rec)
	require.NotNil(t, session)
	assert.True(t, session.HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, session.SameSite)

	req = httptest.NewRequest(http.MethodGet, origin+"/", nil)
	req.AddCookie(session)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "Bearer tok")

	req = httptest.NewRequest(http.MethodGet, origin+"/audit", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, "/login", rec.Header().Get("Location"), "no session, no page")
}

func TestWeb_SavesAnEnvironmentWithScope(t *testing.T) {
	h, st := newTestServer(t)
	origin := "http://127.0.0.1:7878"
	rec := post(h, "/setup", url.Values{"password": {"a-long-enough-password"}, "confirm": {"a-long-enough-password"}}, nil, origin)
	session := sessionFrom(rec)

	pw := "x"
	connID, err := st.SaveConnection(t.Context(), store.Connection{Name: "appdb", Kind: store.KindMySQL, Host: "h", Port: 3306, TLS: store.TLSVerify}, &pw)
	require.NoError(t, err)

	rec = post(h, "/environments", url.Values{
		"name":      {"prod"},
		"source":    {"1"},
		"mode_1":    {"read"},
		"objects_1": {"campaigns: uma linha por campanha\n\ncreator_groups\ncampaigns: duplicada"},
	}, session, origin)
	require.Equal(t, http.StatusSeeOther, rec.Code)

	env, err := st.EnvironmentByName(t.Context(), "prod")
	require.NoError(t, err)
	require.Len(t, env.Sources, 1)
	assert.Equal(t, connID, env.Sources[0].ConnectionID)
	assert.Equal(t, []store.EnvObject{
		{Name: "campaigns", Description: "uma linha por campanha"},
		{Name: "creator_groups"},
	}, env.Sources[0].Objects)
}
