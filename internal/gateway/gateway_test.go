package gateway

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/augusto/datasource-proxy/internal/policy"
	"github.com/augusto/datasource-proxy/internal/source"
	"github.com/augusto/datasource-proxy/internal/store"
	"github.com/augusto/datasource-proxy/internal/vault"
)

type fakeMySQL struct{ statements []string }

func (f *fakeMySQL) QueryReadOnly(_ context.Context, _ store.Connection, statement string, _ source.Limits) (*source.Result, error) {
	f.statements = append(f.statements, statement)
	return &source.Result{Columns: []string{"id"}, Rows: [][]any{{1}}}, nil
}

func newTestGateway(t *testing.T) (*Gateway, *store.Store, *fakeMySQL) {
	t.Helper()
	ctx := context.Background()
	v, _ := vault.New(bytes.Repeat([]byte{1}, 32))
	s, err := store.Open(filepath.Join(t.TempDir(), "dsp.db"), v)
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })

	pw := "secret"
	connID, err := s.SaveConnection(ctx, store.Connection{Name: "appdb", Kind: store.KindMySQL, Host: "10.0.0.1", Port: 3306, Username: "ro", Database: "appdb", TLS: store.TLSVerify}, &pw)
	require.NoError(t, err)
	_, err = s.SaveEnvironment(ctx, store.Environment{Name: "prod", Sources: []store.EnvSource{{
		ConnectionID: connID, Mode: store.ModeRead,
		Objects: []store.EnvObject{{Name: "campaigns", Description: "campanhas"}},
	}}})
	require.NoError(t, err)

	fake := &fakeMySQL{}
	g, err := New(s, fake)
	require.NoError(t, err)
	return g, s, fake
}

func TestGateway_RunsAndAuditsAnAllowedQuery(t *testing.T) {
	ctx := context.Background()
	g, s, fake := newTestGateway(t)

	res, err := g.MySQLQuery(ctx, "prod", "appdb", "SELECT id FROM campaigns", 0)

	require.NoError(t, err)
	assert.Len(t, res.Rows, 1)
	assert.Equal(t, []string{"SELECT id FROM campaigns"}, fake.statements)
	log, _ := s.AuditLog(ctx, 10)
	require.Len(t, log, 1)
	assert.Equal(t, store.DecisionAllow, log[0].Decision)
}

func TestGateway_DeniesWithoutTouchingTheDatabase(t *testing.T) {
	ctx := context.Background()
	g, s, fake := newTestGateway(t)

	cases := []struct{ env, src, sql string }{
		{"prod", "appdb", "DELETE FROM campaigns"},
		{"prod", "appdb", "SELECT * FROM brands"},
		{"staging", "appdb", "SELECT id FROM campaigns"},
		{"prod", "other", "SELECT id FROM campaigns"},
	}
	for _, c := range cases {
		_, err := g.MySQLQuery(ctx, c.env, c.src, c.sql, 0)
		assert.True(t, policy.IsDenied(err), c.sql)
	}

	assert.Empty(t, fake.statements, "a denied call never reaches the datasource")
	log, _ := s.AuditLog(ctx, 10)
	require.Len(t, log, len(cases))
	for _, e := range log {
		assert.Equal(t, store.DecisionDeny, e.Decision)
	}
}

func TestGateway_DescribeTableStaysInScope(t *testing.T) {
	ctx := context.Background()
	g, _, fake := newTestGateway(t)

	_, err := g.MySQLDescribeTable(ctx, "prod", "appdb", "campaigns")
	require.NoError(t, err)
	assert.Equal(t, []string{"SHOW COLUMNS FROM `campaigns`"}, fake.statements)

	for _, table := range []string{"brands", "campaigns`; DROP TABLE x; --", "mysql.user"} {
		_, err := g.MySQLDescribeTable(ctx, "prod", "appdb", table)
		assert.True(t, policy.IsDenied(err), table)
	}
	assert.Len(t, fake.statements, 1)
}

func TestGateway_EnvironmentViewHidesConnectionDetails(t *testing.T) {
	g, _, _ := newTestGateway(t)

	envs, err := g.Environments(context.Background())

	require.NoError(t, err)
	require.Len(t, envs, 1)
	assert.Equal(t, "appdb", envs[0].Sources[0].Name)
	assert.Equal(t, "campanhas", envs[0].Sources[0].Objects[0].Description)
}
