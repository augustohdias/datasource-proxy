package mcpserver

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/augusto/datasource-proxy/internal/gateway"
	"github.com/augusto/datasource-proxy/internal/source"
	"github.com/augusto/datasource-proxy/internal/store"
	"github.com/augusto/datasource-proxy/internal/unlock"
	"github.com/augusto/datasource-proxy/internal/vault"
)

type noMySQL struct{}

func (noMySQL) ExecWrite(context.Context, store.Connection, string, int64, time.Duration) (int64, error) {
	panic("a denied call must never reach the datasource")
}

type noSessions struct{}

func (noSessions) Active(string) (unlock.Session, bool) { return unlock.Session{}, false }

func (noMySQL) QueryReadOnly(context.Context, store.Connection, string, source.Limits) (*source.Result, error) {
	panic("a denied call must never reach the datasource")
}

type bearer struct{ token string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

func newTestEndpoint(t *testing.T) *httptest.Server {
	t.Helper()
	v, _ := vault.New(bytes.Repeat([]byte{1}, 32))
	st, err := store.Open(filepath.Join(t.TempDir(), "dsp.db"), v)
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	connID, err := st.SaveConnection(context.Background(), store.Connection{Name: "appdb", Kind: store.KindMySQL, Host: "h", Port: 3306, Database: "appdb", TLS: store.TLSVerify}, nil)
	require.NoError(t, err)
	_, err = st.SaveEnvironment(context.Background(), store.Environment{Name: "prod", Sources: []store.EnvSource{{ConnectionID: connID, Mode: store.ModeRead, Objects: []store.EnvObject{{Name: "campaigns"}}}}})
	require.NoError(t, err)

	gw, err := gateway.New(st, noMySQL{}, nil, nil, noSessions{})
	require.NoError(t, err)
	srv := httptest.NewServer(Handler(NewServer(gw, nil, "test"), func() string { return "right-token" }))
	t.Cleanup(srv.Close)
	return srv
}

func TestHandler_RejectsAMissingOrWrongToken(t *testing.T) {
	srv := newTestEndpoint(t)
	for _, auth := range []string{"", "Bearer wrong-token"} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(`{}`))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		res, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		res.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
	}
}

func TestServer_ListsToolsAndDeniesAWrite(t *testing.T) {
	srv := newTestEndpoint(t)
	ctx := context.Background()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   srv.URL,
		HTTPClient: &http.Client{Transport: bearer{token: "right-token"}},
	}, nil)
	require.NoError(t, err)
	defer session.Close()

	tools, err := session.ListTools(ctx, nil)
	require.NoError(t, err)
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
	}
	assert.ElementsMatch(t, []string{"list_environments", "describe_environment", "mysql_list_tables", "mysql_describe_table", "mysql_query", "mysql_execute", "read_skill",
		"mongodb_list_collections", "mongodb_describe_collection", "mongodb_find", "mongodb_aggregate", "mongodb_count", "mongodb_insert", "mongodb_update", "mongodb_delete",
		"qdrant_list_collections", "qdrant_describe_collection", "qdrant_scroll", "qdrant_query", "qdrant_count", "qdrant_upsert", "qdrant_set_payload", "qdrant_delete"}, names)

	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "mysql_query", Arguments: map[string]any{
		"environment": "prod", "source": "appdb", "sql": "DELETE FROM campaigns",
	}})
	require.NoError(t, err)
	assert.True(t, res.IsError)
	text := res.Content[0].(*mcp.TextContent).Text
	assert.Contains(t, text, "denied")
	assert.NotContains(t, text, "h:3306", "no connection detail leaks")
}

// recordingMySQL accepts writes and keeps them.
type recordingMySQL struct {
	noMySQL
	writes []string
}

func (m *recordingMySQL) ExecWrite(_ context.Context, _ store.Connection, sql string, _ int64, _ time.Duration) (int64, error) {
	m.writes = append(m.writes, sql)
	return 1, nil
}

// fakeUnlock opens a session for the code 123456.
type fakeUnlock struct{ open map[string]bool }

func (f *fakeUnlock) Active(env string) (unlock.Session, bool) {
	return unlock.Session{ID: "s", Environment: env, Expires: time.Now().Add(time.Hour)}, f.open[env]
}

func (f *fakeUnlock) Unlock(_ context.Context, env, code string) (unlock.Session, error) {
	if code != "123456" {
		return unlock.Session{}, unlock.ErrInvalidCode
	}
	f.open[env] = true
	return unlock.Session{ID: "s", Environment: env}, nil
}

func TestServer_LockedWriteAsksTheUserForTheCode(t *testing.T) {
	ctx := context.Background()
	v, _ := vault.New(bytes.Repeat([]byte{1}, 32))
	st, err := store.Open(filepath.Join(t.TempDir(), "dsp.db"), v)
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	connID, err := st.SaveConnection(ctx, store.Connection{Name: "appdb", Kind: store.KindMySQL, Host: "h", Port: 3306, Database: "appdb", TLS: store.TLSVerify}, nil)
	require.NoError(t, err)
	_, err = st.SaveEnvironment(ctx, store.Environment{Name: "Homologação - App", MaxAffectedRows: 10, Sources: []store.EnvSource{{ConnectionID: connID, Mode: store.ModeWrite, Objects: []store.EnvObject{{Name: "campaigns"}}}}})
	require.NoError(t, err)
	mysql := &recordingMySQL{}
	u := &fakeUnlock{open: map[string]bool{}}
	gw, err := gateway.New(st, mysql, nil, nil, u)
	require.NoError(t, err)
	srv := httptest.NewServer(Handler(NewServer(gw, u, "test"), func() string { return "right-token" }))
	t.Cleanup(srv.Close)

	update := "UPDATE campaigns SET title = 'x' WHERE id = 1"
	execute := &mcp.CallToolParams{Name: "mysql_execute", Arguments: map[string]any{"environment": "Homologação - App", "source": "appdb", "sql": update}}
	connect := func(opts *mcp.ClientOptions) *mcp.ClientSession {
		session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, opts).Connect(ctx, &mcp.StreamableClientTransport{
			Endpoint: srv.URL, HTTPClient: &http.Client{Transport: bearer{token: "right-token"}},
		}, nil)
		require.NoError(t, err)
		t.Cleanup(func() { session.Close() })
		return session
	}
	answering := func(action, code string, asked *int) *mcp.ClientOptions {
		return &mcp.ClientOptions{ElicitationHandler: func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			*asked++
			assert.Contains(t, req.Params.Message, "Homologação - App")
			return &mcp.ElicitResult{Action: action, Content: map[string]any{"code": code}}, nil
		}}
	}

	res, err := connect(nil).CallTool(ctx, execute)
	require.NoError(t, err)
	assert.True(t, res.IsError, "a client without elicitation gets the denial")
	assert.Contains(t, res.Content[0].(*mcp.TextContent).Text, "! dsp unlock 'Homologação - App' <code>")

	asked := 0
	res, err = connect(answering("decline", "", &asked)).CallTool(ctx, execute)
	require.NoError(t, err)
	assert.True(t, res.IsError)
	assert.Equal(t, 1, asked)

	res, err = connect(answering("accept", "000000", &asked)).CallTool(ctx, execute)
	require.NoError(t, err)
	assert.True(t, res.IsError)
	assert.Contains(t, res.Content[0].(*mcp.TextContent).Text, "refused")
	assert.NotContains(t, res.Content[0].(*mcp.TextContent).Text, "000000", "the code never reaches the model")
	assert.Empty(t, mysql.writes)

	res, err = connect(answering("accept", "123456", &asked)).CallTool(ctx, execute)
	require.NoError(t, err)
	assert.False(t, res.IsError, "the right code unlocks and the write runs")
	assert.Equal(t, []string{update}, mysql.writes)
	assert.Equal(t, 3, asked)

	_, err = connect(answering("accept", "123456", &asked)).CallTool(ctx, execute)
	require.NoError(t, err)
	assert.Equal(t, 3, asked, "an unlocked environment does not ask again")
}
