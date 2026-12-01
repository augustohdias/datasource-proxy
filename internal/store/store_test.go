package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/augusto/datasource-proxy/internal/vault"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	v, err := vault.New(bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	s, err := Open(filepath.Join(t.TempDir(), "dsp.db"), v)
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })
	return s
}

func TestStore_ConnectionSecretIsSealedOnDisk(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	v, _ := vault.New(bytes.Repeat([]byte{1}, 32))
	s, err := Open(filepath.Join(dir, "dsp.db"), v)
	require.NoError(t, err)

	pw := "hunter2-very-secret"
	id, err := s.SaveConnection(ctx, Connection{Name: "appdb", Kind: KindMySQL, Host: "10.0.0.1", Port: 3306, Username: "u", Database: "db", TLS: TLSVerify}, &pw)
	require.NoError(t, err)
	c, err := s.Connection(ctx, id)
	require.NoError(t, err)
	assert.True(t, c.HasSecret)

	got, err := s.Secret(ctx, c)
	require.NoError(t, err)
	assert.Equal(t, pw, got)
	require.NoError(t, s.Close())

	raw, err := os.ReadFile(filepath.Join(dir, "dsp.db"))
	require.NoError(t, err)
	assert.NotContains(t, string(raw), pw, "the password never reaches the file in clear")
}

func TestStore_UpdateWithoutPasswordKeepsIt(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	pw := "first"
	c := Connection{Name: "appdb", Kind: KindMySQL, Host: "h", Port: 3306, TLS: TLSVerify}
	id, err := s.SaveConnection(ctx, c, &pw)
	require.NoError(t, err)

	c.ID, c.Host = id, "other-host"
	_, err = s.SaveConnection(ctx, c, nil)
	require.NoError(t, err)

	got, _ := s.Connection(ctx, id)
	assert.Equal(t, "other-host", got.Host)
	secret, _ := s.Secret(ctx, got)
	assert.Equal(t, "first", secret)
}

func TestStore_EnvironmentRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	connID, err := s.SaveConnection(ctx, Connection{Name: "appdb", Kind: KindMySQL, Host: "h", Port: 3306, Database: "db", TLS: TLSVerify}, nil)
	require.NoError(t, err)

	envID, err := s.SaveEnvironment(ctx, Environment{Name: "prod", Sources: []EnvSource{{
		ConnectionID: connID, Mode: ModeRead,
		Objects: []EnvObject{{Name: "campaigns", Description: "uma linha por campanha"}},
	}}})
	require.NoError(t, err)

	env, err := s.EnvironmentByName(ctx, "prod")
	require.NoError(t, err)
	assert.Equal(t, envID, env.ID)
	require.Len(t, env.Sources, 1)
	assert.Equal(t, "appdb", env.Sources[0].Connection)
	assert.Equal(t, ModeRead, env.Sources[0].Mode)
	assert.Equal(t, []EnvObject{{Name: "campaigns", Description: "uma linha por campanha"}}, env.Sources[0].Objects)

	_, err = s.SaveEnvironment(ctx, Environment{ID: envID, Name: "prod"})
	require.NoError(t, err)
	env, _ = s.Environment(ctx, envID)
	assert.Empty(t, env.Sources, "saving replaces the sources")
}

func TestStore_AuditIsAppendOnly(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	require.NoError(t, s.Audit(ctx, AuditEntry{Environment: "prod", Source: "appdb", Tool: "mysql_query", Statement: "SELECT 1", Decision: DecisionAllow}))

	_, err := s.db.Exec(`DELETE FROM audit`)
	assert.Error(t, err)
	_, err = s.db.Exec(`UPDATE audit SET decision = 'deny'`)
	assert.Error(t, err)

	log, err := s.AuditLog(ctx, 10)
	require.NoError(t, err)
	assert.Len(t, log, 1)
}

func TestStore_EnvironmentDefaultsTheAffectedRowsCap(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	id, err := s.SaveEnvironment(ctx, Environment{Name: "prod"})
	require.NoError(t, err)
	env, _ := s.Environment(ctx, id)
	assert.Equal(t, DefaultMaxAffectedRows, env.MaxAffectedRows)

	_, err = s.SaveEnvironment(ctx, Environment{ID: id, Name: "prod", MaxAffectedRows: 5})
	require.NoError(t, err)
	env, _ = s.Environment(ctx, id)
	assert.Equal(t, 5, env.MaxAffectedRows)
}

func TestStore_MongoOptionsAndSRV(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	mongo := Connection{Name: "social", Kind: KindMongoDB, Host: "cluster.example.net", Port: 0, Database: "social", TLS: TLSVerify, Options: "authSource=admin&replicaSet=rs0"}

	id, err := s.SaveConnection(ctx, mongo, nil)
	require.NoError(t, err)
	got, err := s.Connection(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "authSource=admin&replicaSet=rs0", got.Options)
	assert.Equal(t, 0, got.Port, "port 0 is mongodb+srv")

	bad := mongo
	bad.Name, bad.Options = "bad", "tlsInsecure=true"
	_, err = s.SaveConnection(ctx, bad, nil)
	assert.ErrorContains(t, err, "not allowed", "an option off the allow list is refused")

	mysql := Connection{Name: "appdb", Kind: KindMySQL, Host: "h", Port: 0, TLS: TLSVerify}
	_, err = s.SaveConnection(ctx, mysql, nil)
	assert.Error(t, err, "port 0 is only for MongoDB")
	mysql.Port, mysql.Options = 3306, "authSource=admin"
	_, err = s.SaveConnection(ctx, mysql, nil)
	assert.ErrorContains(t, err, "only for MongoDB")
}
