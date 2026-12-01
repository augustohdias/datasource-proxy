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
	srv := httptest.NewServer(Handler(NewServer(gw, "test"), func() string { return "right-token" }))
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
