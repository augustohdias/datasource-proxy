package gateway

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/augusto/datasource-proxy/internal/policy"
	"github.com/augusto/datasource-proxy/internal/source"
	"github.com/augusto/datasource-proxy/internal/store"
	"github.com/augusto/datasource-proxy/internal/unlock"
	"github.com/augusto/datasource-proxy/internal/vault"
)

type fakeMySQL struct {
	statements []string
	affected   int64
}

func (f *fakeMySQL) ExecWrite(_ context.Context, _ store.Connection, statement string, maxAffected int64, _ time.Duration) (int64, error) {
	f.statements = append(f.statements, statement)
	if f.affected > maxAffected {
		return f.affected, &source.ErrTooManyRows{Affected: f.affected, Max: maxAffected}
	}
	return f.affected, nil
}

type fakeSessions map[string]unlock.Session

func (f fakeSessions) Active(env string) (unlock.Session, bool) { s, ok := f[env]; return s, ok }

func (f *fakeMySQL) QueryReadOnly(_ context.Context, _ store.Connection, statement string, _ source.Limits) (*source.Result, error) {
	f.statements = append(f.statements, statement)
	return &source.Result{Columns: []string{"id"}, Rows: [][]any{{1}}}, nil
}

func newTestGateway(t *testing.T) (*Gateway, *store.Store, *fakeMySQL) {
	g, s, f, _ := newTestGatewayWithSessions(t)
	return g, s, f
}

func newTestGatewayWithSessions(t *testing.T) (*Gateway, *store.Store, *fakeMySQL, fakeSessions) {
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
	sessions := fakeSessions{}
	g, err := New(s, fake, sessions)
	require.NoError(t, err)
	return g, s, fake, sessions
}

// setWrite turns the "appdb" source of "prod" into write mode with the given cap.
func setWrite(t *testing.T, s *store.Store, maxAffected int) {
	t.Helper()
	env, err := s.EnvironmentByName(context.Background(), "prod")
	require.NoError(t, err)
	env.Sources[0].Mode = store.ModeWrite
	env.MaxAffectedRows = maxAffected
	_, err = s.SaveEnvironment(context.Background(), env)
	require.NoError(t, err)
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

func TestGateway_WriteNeedsWriteModeAndAnUnlock(t *testing.T) {
	ctx := context.Background()
	g, s, fake, sessions := newTestGatewayWithSessions(t)
	update := "UPDATE campaigns SET title = 'x' WHERE id = 1"

	_, err := g.MySQLExecute(ctx, "prod", "appdb", update)
	assert.ErrorContains(t, err, "read-only", "a read source never writes, unlocked or not")

	setWrite(t, s, 100)
	_, err = g.MySQLExecute(ctx, "prod", "appdb", update)
	assert.ErrorContains(t, err, "dsp unlock prod", "without a session the denial tells the user what to run")
	assert.Empty(t, fake.statements)

	sessions["prod"] = unlock.Session{ID: "sess-1", Environment: "prod", Expires: time.Now().Add(time.Hour)}
	fake.affected = 1
	affected, err := g.MySQLExecute(ctx, "prod", "appdb", update)
	require.NoError(t, err)
	assert.Equal(t, int64(1), affected)
	assert.Equal(t, []string{update}, fake.statements)

	log, _ := s.AuditLog(ctx, 1)
	assert.Equal(t, store.DecisionAllow, log[0].Decision)
	assert.Equal(t, "sess-1", log[0].Session, "the audit names the session that authorized the write")
}

func TestGateway_WritePolicyHoldsEvenUnlocked(t *testing.T) {
	ctx := context.Background()
	g, s, fake, sessions := newTestGatewayWithSessions(t)
	setWrite(t, s, 100)
	sessions["prod"] = unlock.Session{ID: "sess-1", Environment: "prod", Expires: time.Now().Add(time.Hour)}

	for _, sql := range []string{"DELETE FROM campaigns", "DROP TABLE campaigns", "UPDATE brands SET x = 1 WHERE id = 1"} {
		_, err := g.MySQLExecute(ctx, "prod", "appdb", sql)
		assert.True(t, policy.IsDenied(err), sql)
	}
	assert.Empty(t, fake.statements)
}

func TestGateway_WriteAboveTheCapIsDenied(t *testing.T) {
	ctx := context.Background()
	g, s, fake, sessions := newTestGatewayWithSessions(t)
	setWrite(t, s, 5)
	sessions["prod"] = unlock.Session{ID: "sess-1", Environment: "prod", Expires: time.Now().Add(time.Hour)}
	fake.affected = 6

	_, err := g.MySQLExecute(ctx, "prod", "appdb", "UPDATE campaigns SET title = 'x' WHERE id > 0")

	assert.True(t, policy.IsDenied(err))
	assert.ErrorContains(t, err, "rolled back")
	log, _ := s.AuditLog(ctx, 1)
	assert.Equal(t, store.DecisionDeny, log[0].Decision)
}
