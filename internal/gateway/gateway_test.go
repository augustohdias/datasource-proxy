package gateway

import (
	"bytes"
	"context"
	"os"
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
	g, err := New(s, fake, nil, nil, sessions)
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

func TestGateway_LockedWriteOpensTheUnlockPage(t *testing.T) {
	ctx := context.Background()
	g, s, _, _ := newTestGatewayWithSessions(t)
	setWrite(t, s, 100)
	var opened []string
	g.OpenUnlock = func(env string) bool { opened = append(opened, env); return true }

	_, err := g.MySQLExecute(ctx, "prod", "appdb", "UPDATE campaigns SET title = 'x' WHERE id = 1")
	assert.True(t, policy.IsDenied(err))
	assert.ErrorContains(t, err, "open in the user's browser")
	assert.Equal(t, []string{"prod"}, opened)

	g.OpenUnlock = func(string) bool { return false }
	_, err = g.MySQLExecute(ctx, "prod", "appdb", "UPDATE campaigns SET title = 'x' WHERE id = 1")
	assert.ErrorContains(t, err, "dsp unlock prod <code>", "without a browser the denial still says what to run")
}

func TestShellQuote(t *testing.T) {
	assert.Equal(t, "prod", shellQuote("prod"))
	assert.Equal(t, "'Homologação - App'", shellQuote("Homologação - App"))
	assert.Equal(t, `'it'\''s'`, shellQuote("it's"))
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

func writeSkill(t *testing.T, dir, folder, name, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, folder), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, folder, name), []byte(content), 0o644))
}

func newSkillsGateway(t *testing.T) (*Gateway, *store.Store) {
	t.Helper()
	g, s, _ := newTestGateway(t)
	dir := t.TempDir()
	for _, f := range []string{"sql", "mongodb", "qdrant"} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, f), 0o755))
	}
	writeSkill(t, dir, "sql", "campaigns.md", "---\ncollection: campaigns\nenvironment: prod\ndatabase: appdb\n---\nUse brand_id para filtrar.")
	writeSkill(t, dir, "sql", "brands.md", "---\ncollection: brands\nenvironment: prod\n---\nMarcas.")
	writeSkill(t, dir, "sql", "other-db.md", "---\ncollection: campaigns\nenvironment: prod\ndatabase: otherdb\n---\nOutro banco.")
	require.NoError(t, s.SetSetting(context.Background(), SkillsDirKey, []byte(dir)))
	return g, s
}

func TestGateway_SkillOfAnObjectInScope(t *testing.T) {
	ctx := context.Background()
	g, _ := newSkillsGateway(t)

	body, err := g.ReadSkill(ctx, "prod", "appdb", "Campaigns")
	require.NoError(t, err)
	assert.Equal(t, "Use brand_id para filtrar.", body, "the skill of the source's database, not of another one")

	env, err := g.Environment(ctx, "prod")
	require.NoError(t, err)
	assert.Equal(t, []string{"campaigns"}, env.Sources[0].Skills)
	assert.True(t, env.Sources[0].Objects[0].HasSkill)
}

func TestGateway_ASkillNeverGrantsAccess(t *testing.T) {
	ctx := context.Background()
	g, _ := newSkillsGateway(t)

	_, err := g.ReadSkill(ctx, "prod", "appdb", "brands")
	assert.True(t, policy.IsDenied(err), "brands has a skill but is outside the scope")

	_, err = g.MySQLQuery(ctx, "prod", "appdb", "SELECT * FROM brands", 0)
	assert.True(t, policy.IsDenied(err), "the skill does not open the table to queries")

	env, _ := g.Environment(ctx, "prod")
	assert.NotContains(t, env.Sources[0].Skills, "brands")
}

func TestGateway_WildcardScopeListsEverySkillOfTheSource(t *testing.T) {
	ctx := context.Background()
	g, s := newSkillsGateway(t)
	env, _ := s.EnvironmentByName(ctx, "prod")
	env.Sources[0].Objects = []store.EnvObject{{Name: "*"}}
	_, err := s.SaveEnvironment(ctx, env)
	require.NoError(t, err)

	view, err := g.Environment(ctx, "prod")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"campaigns", "brands"}, view.Sources[0].Skills)
	body, err := g.ReadSkill(ctx, "prod", "appdb", "brands")
	require.NoError(t, err)
	assert.Equal(t, "Marcas.", body)
}
