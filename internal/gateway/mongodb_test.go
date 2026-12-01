package gateway

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/augusto/datasource-proxy/internal/policy"
	"github.com/augusto/datasource-proxy/internal/source"
	"github.com/augusto/datasource-proxy/internal/store"
	"github.com/augusto/datasource-proxy/internal/unlock"
	"github.com/augusto/datasource-proxy/internal/vault"
)

type fakeMongo struct {
	calls       []string
	docs        []any
	collections []string
	matched     int64
}

func (f *fakeMongo) ListCollections(context.Context, store.Connection) ([]string, error) {
	f.calls = append(f.calls, "list")
	return f.collections, nil
}

func (f *fakeMongo) Find(_ context.Context, _ store.Connection, coll string, _, _, _ bson.D, _ int64, limits source.Limits) (*source.Documents, error) {
	f.calls = append(f.calls, "find "+coll)
	return &source.Documents{Documents: f.docs}, nil
}

func (f *fakeMongo) Aggregate(_ context.Context, _ store.Connection, coll string, _ bson.A, _ source.Limits) (*source.Documents, error) {
	f.calls = append(f.calls, "aggregate "+coll)
	return &source.Documents{Documents: f.docs}, nil
}

func (f *fakeMongo) Count(_ context.Context, _ store.Connection, coll string, _ bson.D, _ time.Duration) (int64, error) {
	f.calls = append(f.calls, "count "+coll)
	return 7, nil
}

func (f *fakeMongo) InsertMany(_ context.Context, _ store.Connection, coll string, docs bson.A, _ time.Duration) (int64, error) {
	f.calls = append(f.calls, "insert "+coll)
	return int64(len(docs)), nil
}

func (f *fakeMongo) UpdateBounded(_ context.Context, _ store.Connection, coll string, _, _ bson.D, max int64, _ time.Duration) (int64, error) {
	f.calls = append(f.calls, "update "+coll)
	if f.matched > max {
		return 0, &source.ErrTooManyDocuments{Max: max}
	}
	return f.matched, nil
}

func (f *fakeMongo) DeleteBounded(_ context.Context, _ store.Connection, coll string, _ bson.D, max int64, _ time.Duration) (int64, error) {
	f.calls = append(f.calls, "delete "+coll)
	if f.matched > max {
		return 0, &source.ErrTooManyDocuments{Max: max}
	}
	return f.matched, nil
}

// newMongoGateway sets environment "prod" with the MongoDB source "social" exposing "creators".
func newMongoGateway(t *testing.T, mode store.Mode, objects ...string) (*Gateway, *store.Store, *fakeMongo, fakeSessions) {
	t.Helper()
	ctx := context.Background()
	v, _ := vault.New(bytes.Repeat([]byte{1}, 32))
	s, err := store.Open(filepath.Join(t.TempDir(), "dsp.db"), v)
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })

	connID, err := s.SaveConnection(ctx, store.Connection{Name: "social", Kind: store.KindMongoDB, Host: "cluster.example.net", Port: 0, Database: "social", TLS: store.TLSVerify, Options: "authSource=admin"}, nil)
	require.NoError(t, err)
	if len(objects) == 0 {
		objects = []string{"creators"}
	}
	var objs []store.EnvObject
	for _, o := range objects {
		objs = append(objs, store.EnvObject{Name: o})
	}
	_, err = s.SaveEnvironment(ctx, store.Environment{Name: "prod", MaxAffectedRows: 3, Sources: []store.EnvSource{{ConnectionID: connID, Mode: mode, Objects: objs}}})
	require.NoError(t, err)

	fake := &fakeMongo{}
	sessions := fakeSessions{}
	g, err := New(s, &fakeMySQL{}, fake, nil, sessions)
	require.NoError(t, err)
	return g, s, fake, sessions
}

func TestMongo_ReadsInScopeAreAudited(t *testing.T) {
	ctx := context.Background()
	g, s, fake, _ := newMongoGateway(t, store.ModeRead)
	fake.docs = []any{map[string]any{"_id": 1}}

	res, err := g.MongoFind(ctx, "prod", "social", "creators", `{"status": "active"}`, `{"name": 1}`, `{"createdAt": -1}`, 0, 10)
	require.NoError(t, err)
	assert.Len(t, res.Documents, 1)

	_, err = g.MongoAggregate(ctx, "prod", "social", "creators", `[{"$group": {"_id": "$country", "n": {"$sum": 1}}}]`, 0)
	require.NoError(t, err)

	n, err := g.MongoCount(ctx, "prod", "social", "creators", "")
	require.NoError(t, err)
	assert.Equal(t, int64(7), n)

	assert.Equal(t, []string{"find creators", "aggregate creators", "count creators"}, fake.calls)
	log, _ := s.AuditLog(ctx, 10)
	require.Len(t, log, 3)
	assert.Equal(t, "mongodb_find", log[2].Tool)
	assert.Contains(t, log[2].Statement, `db.creators.find({"status": "active"}`)
}

func TestMongo_DeniesWithoutTouchingTheDatabase(t *testing.T) {
	ctx := context.Background()
	g, s, fake, _ := newMongoGateway(t, store.ModeRead)

	_, err := g.MongoFind(ctx, "prod", "social", "invoices", "", "", "", 0, 0)
	assert.True(t, policy.IsDenied(err), "collection outside the scope")
	_, err = g.MongoFind(ctx, "prod", "social", "creators", `{"$where": "1"}`, "", "", 0, 0)
	assert.True(t, policy.IsDenied(err), "$where")
	_, err = g.MongoFind(ctx, "prod", "social", "creators", "", "", "", -1, 0)
	assert.True(t, policy.IsDenied(err), "negative skip")
	_, err = g.MongoAggregate(ctx, "prod", "social", "creators", `[{"$out": "copy"}]`, 0)
	assert.True(t, policy.IsDenied(err), "$out")
	_, err = g.MongoAggregate(ctx, "prod", "social", "creators", `[{"$lookup": {"from": "invoices", "localField": "a", "foreignField": "b", "as": "c"}}]`, 0)
	assert.True(t, policy.IsDenied(err), "$lookup out of scope")
	_, err = g.MongoCount(ctx, "prod", "social", "creators", `{"a": {"$function": {}}}`)
	assert.True(t, policy.IsDenied(err), "$function")
	_, err = g.MySQLQuery(ctx, "prod", "social", "SELECT 1", 0)
	assert.True(t, policy.IsDenied(err), "a MongoDB source never answers a MySQL tool")

	assert.Empty(t, fake.calls)
	log, _ := s.AuditLog(ctx, 10)
	require.Len(t, log, 7)
	for _, e := range log {
		assert.Equal(t, store.DecisionDeny, e.Decision)
	}
}

func TestMongo_ListCollections(t *testing.T) {
	ctx := context.Background()
	g, _, fake, _ := newMongoGateway(t, store.ModeRead)
	names, err := g.MongoListCollections(ctx, "prod", "social")
	require.NoError(t, err)
	assert.Equal(t, []string{"creators"}, names)
	assert.Empty(t, fake.calls, "an explicit scope is listed from the configuration")

	g, _, fake, _ = newMongoGateway(t, store.ModeRead, "*")
	fake.collections = []string{"posts", "system.views", "creators"}
	names, err = g.MongoListCollections(ctx, "prod", "social")
	require.NoError(t, err)
	assert.Equal(t, []string{"creators", "posts"}, names)
}

func TestMongo_DescribeInfersFields(t *testing.T) {
	ctx := context.Background()
	g, _, fake, _ := newMongoGateway(t, store.ModeRead)
	fake.docs = []any{
		map[string]any{"_id": map[string]any{"$oid": "x"}, "name": "a", "stats": map[string]any{"followers": 10.0}, "tags": []any{"x"}},
		map[string]any{"_id": map[string]any{"$oid": "y"}, "name": nil, "createdAt": map[string]any{"$date": "2026-01-01T00:00:00Z"}},
	}

	view, err := g.MongoDescribeCollection(ctx, "prod", "social", "creators")

	require.NoError(t, err)
	assert.Equal(t, 2, view.Sampled)
	byPath := map[string]FieldView{}
	for _, f := range view.Fields {
		byPath[f.Path] = f
	}
	assert.Equal(t, []string{"oid"}, byPath["_id"].Types)
	assert.Equal(t, 2, byPath["_id"].Seen)
	assert.Equal(t, []string{"null", "string"}, byPath["name"].Types)
	assert.Equal(t, []string{"number"}, byPath["stats.followers"].Types)
	assert.Equal(t, []string{"string"}, byPath["tags[]"].Types)
	assert.Equal(t, []string{"date"}, byPath["createdAt"].Types)
}

func TestMongo_WriteNeedsWriteModeAnUnlockAndTheCap(t *testing.T) {
	ctx := context.Background()
	g, s, fake, sessions := newMongoGateway(t, store.ModeRead)
	_, err := g.MongoUpdate(ctx, "prod", "social", "creators", `{"_id": 1}`, `{"$set": {"a": 1}}`)
	assert.ErrorContains(t, err, "read-only")

	g, s, fake, sessions = newMongoGateway(t, store.ModeWrite)
	_, err = g.MongoDelete(ctx, "prod", "social", "creators", `{"_id": 1}`)
	assert.ErrorContains(t, err, "dsp unlock prod")
	assert.Empty(t, fake.calls)

	sessions["prod"] = unlock.Session{ID: "sess-9", Environment: "prod", Expires: time.Now().Add(time.Hour)}
	fake.matched = 2
	n, err := g.MongoUpdate(ctx, "prod", "social", "creators", `{"status": "x"}`, `{"$set": {"status": "y"}}`)
	require.NoError(t, err)
	assert.Equal(t, int64(2), n)
	log, _ := s.AuditLog(ctx, 1)
	assert.Equal(t, "sess-9", log[0].Session)

	n, err = g.MongoInsert(ctx, "prod", "social", "creators", `[{"a": 1}, {"a": 2}]`)
	require.NoError(t, err)
	assert.Equal(t, int64(2), n)

	fake.matched = 4
	_, err = g.MongoDelete(ctx, "prod", "social", "creators", `{"status": "x"}`)
	assert.True(t, policy.IsDenied(err))
	assert.ErrorContains(t, err, "nothing was written")

	calls := len(fake.calls)
	for _, c := range []func() error{
		func() error { _, err := g.MongoDelete(ctx, "prod", "social", "creators", `{}`); return err },
		func() error {
			_, err := g.MongoUpdate(ctx, "prod", "social", "creators", `{"a": 1}`, `{"a": 2}`)
			return err
		},
		func() error {
			_, err := g.MongoUpdate(ctx, "prod", "social", "invoices", `{"a": 1}`, `{"$set": {"a": 2}}`)
			return err
		},
		func() error {
			_, err := g.MongoInsert(ctx, "prod", "social", "creators", `[{"a":1},{"a":2},{"a":3},{"a":4}]`)
			return err
		},
	} {
		assert.True(t, policy.IsDenied(c()))
	}
	assert.Len(t, fake.calls, calls, "the policy holds even with the environment unlocked")
}
