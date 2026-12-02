package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/augusto/datasource-proxy/internal/store"
	"github.com/augusto/datasource-proxy/internal/unlock"
	"github.com/augusto/datasource-proxy/internal/vault"
)

func newTestServer(t *testing.T) (http.Handler, *store.Store) {
	h, st, _ := newTestServerWithUnlock(t)
	return h, st
}

func newTestServerWithUnlock(t *testing.T) (http.Handler, *store.Store, *unlock.Manager) {
	t.Helper()
	v, _ := vault.New(bytes.Repeat([]byte{1}, 32))
	st, err := store.Open(filepath.Join(t.TempDir(), "dsp.db"), v)
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	u := unlock.New(st)
	s, err := New(st, u, Hooks{MCPToken: func() string { return "tok" }, MCPURL: "http://127.0.0.1:7878/mcp",
		ListObjects: func(context.Context, store.Connection) ([]string, error) {
			return []string{"creator_groups", "campaigns", "brands"}, nil
		}})
	require.NoError(t, err)
	return s.Handler(), st, u
}

// enroll configures the 2FA and returns its secret.
func enroll(t *testing.T, u *unlock.Manager) string {
	t.Helper()
	key, err := u.BeginEnrollment(context.Background())
	require.NoError(t, err)
	require.NoError(t, u.ConfirmEnrollment(context.Background(), totpCode(t, key.Secret(), time.Now().Add(-30*time.Second))))
	return key.Secret()
}

func totpCode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	c, err := totp.GenerateCode(secret, at)
	require.NoError(t, err)
	return c
}

func get(h http.Handler, path string, cookie *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7878"+path, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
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
	assert.Equal(t, http.StatusForbidden, post(h, "/setup", form, nil, "null").Code)
}

// fetchPost sends a form the way a current browser does, with Sec-Fetch-Site and, under
// no-referrer, "Origin: null".
func fetchPost(h http.Handler, site string, form url.Values) int {
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7878/setup", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "null")
	req.Header.Set("Sec-Fetch-Site", site)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func TestWeb_SecFetchSiteDecides(t *testing.T) {
	h, _ := newTestServer(t)
	form := url.Values{"password": {"a-long-enough-password"}, "confirm": {"a-long-enough-password"}}

	assert.Equal(t, http.StatusForbidden, fetchPost(h, "cross-site", form))
	assert.Equal(t, http.StatusForbidden, fetchPost(h, "same-site", form), "another port on localhost is another origin")
	assert.NotEqual(t, http.StatusForbidden, fetchPost(h, "same-origin", form), "the setup form of the page itself")
}

func TestWeb_SetupLoginAndProtectedPages(t *testing.T) {
	h, _, u := newTestServerWithUnlock(t)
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
	assert.Contains(t, rec.Body.String(), "Senha ou código incorretos")

	rec = post(h, "/login", url.Values{"password": {"a-long-enough-password"}}, nil, origin)
	session := sessionFrom(rec)
	require.NotNil(t, session)
	assert.True(t, session.HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, session.SameSite)

	assert.Equal(t, "/2fa", get(h, "/", session).Header().Get("Location"), "every page leads to the 2FA setup until it is done")
	assert.Equal(t, http.StatusOK, get(h, "/2fa", session).Code)
	assert.Equal(t, "image/png", get(h, "/2fa/qr.png", session).Header().Get("Content-Type"))

	secret := enroll(t, u)
	rec = get(h, "/", session)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "Bearer tok")
	assert.Equal(t, http.StatusNotFound, get(h, "/2fa/qr.png", session).Code, "the QR code is gone once enrolled")

	rec = post(h, "/login", url.Values{"password": {"a-long-enough-password"}}, nil, origin)
	assert.Nil(t, sessionFrom(rec), "with 2FA the password alone does not log in")
	rec = post(h, "/login", url.Values{"password": {"a-long-enough-password"}, "code": {totpCode(t, secret, time.Now())}}, nil, origin)
	assert.NotNil(t, sessionFrom(rec))

	req = httptest.NewRequest(http.MethodGet, origin+"/audit", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, "/login", rec.Header().Get("Location"), "no session, no page")
}

func TestWeb_SavesAnEnvironmentWithScope(t *testing.T) {
	h, st, u := newTestServerWithUnlock(t)
	origin := "http://127.0.0.1:7878"
	rec := post(h, "/setup", url.Values{"password": {"a-long-enough-password"}, "confirm": {"a-long-enough-password"}}, nil, origin)
	session := sessionFrom(rec)
	enroll(t, u)

	pw := "x"
	connID, err := st.SaveConnection(t.Context(), store.Connection{Name: "appdb", Kind: store.KindMySQL, Host: "h", Port: 3306, TLS: store.TLSVerify}, &pw)
	require.NoError(t, err)

	rec = post(h, "/environments", url.Values{
		"name":              {"prod"},
		"source":            {"1"},
		"mode_1":            {"write"},
		"max_affected_rows": {"7"},
		"objects_1":         {"campaigns", " creator_groups ", "Campaigns", ""},
	}, session, origin)
	require.Equal(t, http.StatusSeeOther, rec.Code)

	env, err := st.EnvironmentByName(t.Context(), "prod")
	require.NoError(t, err)
	require.Len(t, env.Sources, 1)
	assert.Equal(t, connID, env.Sources[0].ConnectionID)
	assert.Equal(t, store.ModeWrite, env.Sources[0].Mode)
	assert.Equal(t, 7, env.MaxAffectedRows)
	assert.Equal(t, []store.EnvObject{{Name: "campaigns"}, {Name: "creator_groups"}}, env.Sources[0].Objects)

	page := get(h, "/environments/"+strconv.FormatInt(env.ID, 10), session).Body.String()
	assert.Contains(t, page, `name="objects_1" value="brands" >`, "the picker lists what the datasource has")
	assert.Contains(t, page, `name="objects_1" value="campaigns" checked>`)
	assert.Contains(t, page, `name="objects_1" value="creator_groups" checked>`)
	assert.NotContains(t, page, `name="all_1" checked`)

	rec = post(h, "/environments", url.Values{
		"id": {strconv.FormatInt(env.ID, 10)}, "name": {"prod"}, "source": {"1"}, "mode_1": {"read"},
		"max_affected_rows": {"7"}, "all_1": {"on"}, "objects_1": {"campaigns"},
	}, session, origin)
	require.Equal(t, http.StatusSeeOther, rec.Code)
	env, _ = st.EnvironmentByName(t.Context(), "prod")
	assert.Equal(t, []store.EnvObject{{Name: "*"}}, env.Sources[0].Objects, "the tick allows every object")
	page = get(h, "/environments/"+strconv.FormatInt(env.ID, 10), session).Body.String()
	assert.Contains(t, page, `name="all_1" checked`)

	assert.Equal(t, http.StatusOK, get(h, "/static/env.js", nil).Code)
}

func apiPost(h http.Handler, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7878"+path, strings.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestWeb_APIAnswersOnlyTheCommandLine(t *testing.T) {
	h, _, _ := newTestServerWithUnlock(t)
	body := `{"environment":"prod","code":"123456"}`

	assert.Equal(t, http.StatusForbidden, apiPost(h, "/api/unlock", body, nil).Code, "no CLI header")
	assert.Equal(t, http.StatusForbidden, apiPost(h, "/api/unlock", body, map[string]string{"X-DSP-CLI": "1", "Origin": "http://127.0.0.1:7878"}).Code,
		"a browser always sends Origin")
}

func TestWeb_APIUnlocksWithAValidCode(t *testing.T) {
	h, st, u := newTestServerWithUnlock(t)
	secret := enroll(t, u)
	_, err := st.SaveEnvironment(context.Background(), store.Environment{Name: "prod"})
	require.NoError(t, err)
	cli := map[string]string{"X-DSP-CLI": "1"}

	rec := apiPost(h, "/api/unlock", `{"environment":"prod","code":"000000"}`, cli)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	_, ok := u.Active("prod")
	assert.False(t, ok)

	rec = apiPost(h, "/api/unlock", `{"environment":"prod","code":"`+totpCode(t, secret, time.Now())+`"}`, cli)
	require.Equal(t, http.StatusOK, rec.Code)
	var session unlock.Session
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &session))
	assert.Equal(t, "prod", session.Environment)
	_, ok = u.Active("prod")
	assert.True(t, ok)

	assert.Equal(t, http.StatusOK, apiPost(h, "/api/lock", `{"environment":"prod"}`, cli).Code)
	_, ok = u.Active("prod")
	assert.False(t, ok)
}

func TestWeb_SkillsPageValidatesTheDirectoryAndShowsStatus(t *testing.T) {
	h, st, u := newTestServerWithUnlock(t)
	origin := "http://127.0.0.1:7878"
	session := sessionFrom(post(h, "/setup", url.Values{"password": {"a-long-enough-password"}, "confirm": {"a-long-enough-password"}}, nil, origin))
	enroll(t, u)

	rec := post(h, "/skills", url.Values{"dir": {t.TempDir()}}, session, origin)
	assert.Contains(t, rec.Body.String(), "subdirectories", "a folder without sql, mongodb and qdrant is refused")

	dir := t.TempDir()
	for _, f := range []string{"sql", "mongodb", "qdrant"} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, f), 0o755))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sql", "campaigns.md"), []byte("---\ncollection: campaigns\nenvironment: prod\n---\nx"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sql", "broken.md"), []byte("no front matter"), 0o644))
	rec = post(h, "/skills", url.Values{"dir": {dir}}, session, origin)
	require.Equal(t, http.StatusSeeOther, rec.Code)

	body := get(h, "/skills", session).Body.String()
	assert.Contains(t, body, "o ambiente prod não existe")
	assert.Contains(t, body, "broken.md")

	pw := "x"
	connID, err := st.SaveConnection(context.Background(), store.Connection{Name: "appdb", Kind: store.KindMySQL, Host: "h", Port: 3306, TLS: store.TLSVerify}, &pw)
	require.NoError(t, err)
	_, err = st.SaveEnvironment(context.Background(), store.Environment{Name: "prod", Sources: []store.EnvSource{{ConnectionID: connID, Mode: store.ModeRead}}})
	require.NoError(t, err)
	assert.Contains(t, get(h, "/skills", session).Body.String(), "fora do escopo")
}

func TestWeb_MongoConnectionFromAConnectionString(t *testing.T) {
	h, st, u := newTestServerWithUnlock(t)
	origin := "http://127.0.0.1:7878"
	rec := post(h, "/setup", url.Values{"password": {"a-long-enough-password"}, "confirm": {"a-long-enough-password"}}, nil, origin)
	session := sessionFrom(rec)
	enroll(t, u)

	rec = post(h, "/connections", url.Values{
		"name": {"social"}, "kind": {"mongodb"}, "tls": {"off"}, "port": {""},
		"uri": {"mongodb+srv://ro:s%40cret@cluster.example.net/social?retryWrites=true"},
	}, session, origin)
	require.Equal(t, http.StatusSeeOther, rec.Code, rec.Body.String())

	c, err := st.Connection(t.Context(), 1)
	require.NoError(t, err)
	assert.Equal(t, "cluster.example.net", c.Host)
	assert.Zero(t, c.Port)
	assert.Equal(t, "ro", c.Username)
	assert.Equal(t, "social", c.Database)
	assert.Equal(t, store.TLSVerify, c.TLS, "the string decides TLS, not the hidden select")
	secret, err := st.Secret(t.Context(), c)
	require.NoError(t, err)
	assert.Equal(t, "s@cret", secret)

	page := get(h, "/connections/1", session)
	assert.Contains(t, page.Body.String(), `value="mongodb&#43;srv://ro@cluster.example.net/social?retryWrites=true"`)
	assert.NotContains(t, page.Body.String(), "cret")

	rec = post(h, "/connections", url.Values{"id": {"1"}, "name": {"social"}, "kind": {"mongodb"}, "uri": {"mongodb+srv://ro@cluster.example.net/social"}}, session, origin)
	require.Equal(t, http.StatusSeeOther, rec.Code)
	c, _ = st.Connection(t.Context(), 1)
	secret, _ = st.Secret(t.Context(), c)
	assert.Equal(t, "s@cret", secret, "a string without a password keeps the stored one")

	rec = post(h, "/connections", url.Values{"id": {"1"}, "name": {"social"}, "kind": {"mongodb"}, "uri": {"mongodb+srv://ro:other@cluster.example.net"}}, session, origin)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "needs the database")
	assert.NotContains(t, rec.Body.String(), "other@", "a refused string is not echoed back")
}

func TestWeb_QdrantConnectionTakesHostPortAndAPIKey(t *testing.T) {
	h, st, u := newTestServerWithUnlock(t)
	origin := "http://127.0.0.1:7878"
	rec := post(h, "/setup", url.Values{"password": {"a-long-enough-password"}, "confirm": {"a-long-enough-password"}}, nil, origin)
	session := sessionFrom(rec)
	enroll(t, u)

	rec = post(h, "/connections", url.Values{
		"name": {"vectors"}, "kind": {"qdrant"}, "host": {"xyz.cloud.qdrant.io"}, "port": {""}, "tls": {"verify"},
		"username": {"left-over"}, "database": {"left-over"}, "password": {"not-this"}, "api_key": {"the-key"},
	}, session, origin)
	require.Equal(t, http.StatusSeeOther, rec.Code, rec.Body.String())

	c, err := st.Connection(t.Context(), 1)
	require.NoError(t, err)
	assert.Equal(t, 6333, c.Port)
	assert.Empty(t, c.Username, "fields hidden for Qdrant are not saved")
	assert.Empty(t, c.Database)
	secret, err := st.Secret(t.Context(), c)
	require.NoError(t, err)
	assert.Equal(t, "the-key", secret)

	rec = post(h, "/connections", url.Values{"id": {"1"}, "name": {"vectors"}, "kind": {"qdrant"}, "host": {"xyz.cloud.qdrant.io"}, "port": {"6334"}, "tls": {"verify"}}, session, origin)
	require.Equal(t, http.StatusSeeOther, rec.Code)
	c, _ = st.Connection(t.Context(), 1)
	secret, _ = st.Secret(t.Context(), c)
	assert.Equal(t, 6334, c.Port)
	assert.Equal(t, "the-key", secret, "an empty API key keeps the stored one")
}

func TestObjectRows_KeepsPickedObjectsTheDatasourceNoLongerLists(t *testing.T) {
	env := store.Environment{Sources: []store.EnvSource{{ConnectionID: 1, Objects: []store.EnvObject{{Name: "Campaigns"}, {Name: "old_table"}}}}}
	rows := objectRows(env, connectionObjects{Connection: store.Connection{ID: 1}, Available: []string{"brands", "campaigns"}})
	assert.Equal(t, []objectRow{{Name: "brands"}, {Name: "campaigns", Checked: true}, {Name: "old_table", Checked: true}}, rows)

	rows = objectRows(env, connectionObjects{Connection: store.Connection{ID: 1}, ListError: "timeout"})
	assert.Equal(t, []objectRow{{Name: "Campaigns", Checked: true}, {Name: "old_table", Checked: true}}, rows, "a failed listing still shows what is picked")
}
