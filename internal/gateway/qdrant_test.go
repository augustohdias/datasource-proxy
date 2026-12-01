package gateway

import (
	"bytes"
	"context"
	"math"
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

type fakeQdrant struct {
	calls       []string
	collections []string
	matched     int64
	lastQuery   source.QdrantQuery
}

func (f *fakeQdrant) ListCollections(context.Context, store.Connection) ([]string, error) {
	f.calls = append(f.calls, "list")
	return f.collections, nil
}

func (f *fakeQdrant) CollectionInfo(_ context.Context, _ store.Connection, coll string) (map[string]any, error) {
	f.calls = append(f.calls, "info "+coll)
	return map[string]any{"collection": coll}, nil
}

func (f *fakeQdrant) Scroll(_ context.Context, _ store.Connection, coll string, _ source.QdrantScroll, _ source.Limits) (*source.Points, error) {
	f.calls = append(f.calls, "scroll "+coll)
	return &source.Points{Points: []any{map[string]any{"id": 1}}}, nil
}

func (f *fakeQdrant) Query(_ context.Context, _ store.Connection, coll string, req source.QdrantQuery, _ source.Limits) (*source.Points, error) {
	f.calls = append(f.calls, "query "+coll)
	f.lastQuery = req
	return &source.Points{Points: []any{}}, nil
}

func (f *fakeQdrant) Count(_ context.Context, _ store.Connection, coll string, _ map[string]any, _ time.Duration) (int64, error) {
	f.calls = append(f.calls, "count "+coll)
	return 3, nil
}

func (f *fakeQdrant) Upsert(_ context.Context, _ store.Connection, coll string, points []any, _ time.Duration) (int64, error) {
	f.calls = append(f.calls, "upsert "+coll)
	return int64(len(points)), nil
}

func (f *fakeQdrant) SetPayloadBounded(_ context.Context, _ store.Connection, coll string, _, _ map[string]any, max int64, _ time.Duration) (int64, error) {
	f.calls = append(f.calls, "set_payload "+coll)
	if f.matched > max {
		return 0, &source.ErrTooManyPoints{Max: max}
	}
	return f.matched, nil
}

func (f *fakeQdrant) DeleteBounded(_ context.Context, _ store.Connection, coll string, _ map[string]any, max int64, _ time.Duration) (int64, error) {
	f.calls = append(f.calls, "delete "+coll)
	if f.matched > max {
		return 0, &source.ErrTooManyPoints{Max: max}
	}
	return f.matched, nil
}

// newQdrantGateway sets environment "prod" with the Qdrant source "vectors" exposing "creators".
func newQdrantGateway(t *testing.T, mode store.Mode, objects ...string) (*Gateway, *store.Store, *fakeQdrant, fakeSessions) {
	t.Helper()
	ctx := context.Background()
	v, _ := vault.New(bytes.Repeat([]byte{1}, 32))
	s, err := store.Open(filepath.Join(t.TempDir(), "dsp.db"), v)
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })

	key := "api-key"
	connID, err := s.SaveConnection(ctx, store.Connection{Name: "vectors", Kind: store.KindQdrant, Host: "qdrant.internal", Port: 6333, TLS: store.TLSVerify}, &key)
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

	fake := &fakeQdrant{}
	sessions := fakeSessions{}
	g, err := New(s, &fakeMySQL{}, &fakeMongo{}, fake, sessions)
	require.NoError(t, err)
	return g, s, fake, sessions
}

func TestQdrant_ReadsInScopeAreAudited(t *testing.T) {
	ctx := context.Background()
	g, s, fake, _ := newQdrantGateway(t, store.ModeRead)
	filter := `{"must": [{"key": "country", "match": {"value": "BR"}}]}`

	res, err := g.QdrantScroll(ctx, "prod", "vectors", "creators", "", QdrantReadOptions{Filter: filter, PayloadFields: []string{"name"}})
	require.NoError(t, err)
	assert.Len(t, res.Points, 1)

	_, err = g.QdrantQuery(ctx, "prod", "vectors", "creators", []float64{0.1, 0.2}, "", "", 0.5, QdrantReadOptions{Filter: filter})
	require.NoError(t, err)
	assert.Equal(t, []float64{0.1, 0.2}, fake.lastQuery.Vector)

	_, err = g.QdrantQuery(ctx, "prod", "vectors", "creators", nil, "42", "image", 0, QdrantReadOptions{})
	require.NoError(t, err)
	assert.EqualValues(t, "42", fake.lastQuery.PointID)
	assert.Equal(t, "image", fake.lastQuery.Using)

	n, err := g.QdrantCount(ctx, "prod", "vectors", "creators", "")
	require.NoError(t, err)
	assert.Equal(t, int64(3), n)

	_, err = g.QdrantDescribeCollection(ctx, "prod", "vectors", "creators")
	require.NoError(t, err)

	assert.Equal(t, []string{"scroll creators", "query creators", "query creators", "count creators", "info creators"}, fake.calls)
	log, _ := s.AuditLog(ctx, 10)
	require.Len(t, log, 5)
	assert.Equal(t, "qdrant_scroll", log[4].Tool)
	assert.Contains(t, log[4].Statement, `"country"`)
}

func TestQdrant_DeniesWithoutTouchingTheServer(t *testing.T) {
	ctx := context.Background()
	g, s, fake, _ := newQdrantGateway(t, store.ModeRead)

	cases := []func() error{
		func() error {
			_, err := g.QdrantScroll(ctx, "prod", "vectors", "invoices", "", QdrantReadOptions{})
			return err
		},
		func() error {
			_, err := g.QdrantScroll(ctx, "prod", "vectors", "creators", "", QdrantReadOptions{Filter: `{"must": [{"script": 1}]}`})
			return err
		},
		func() error {
			_, err := g.QdrantScroll(ctx, "prod", "vectors", "creators", "-5", QdrantReadOptions{})
			return err
		},
		func() error {
			_, err := g.QdrantQuery(ctx, "prod", "vectors", "creators", nil, "", "", 0, QdrantReadOptions{})
			return err
		},
		func() error {
			_, err := g.QdrantQuery(ctx, "prod", "vectors", "creators", []float64{1}, "7", "", 0, QdrantReadOptions{})
			return err
		},
		func() error {
			_, err := g.QdrantQuery(ctx, "prod", "vectors", "creators", []float64{math.NaN()}, "", "", 0, QdrantReadOptions{})
			return err
		},
		func() error {
			_, err := g.QdrantQuery(ctx, "prod", "vectors", "creators", []float64{1}, "", "a/b", 0, QdrantReadOptions{})
			return err
		},
		func() error {
			_, err := g.QdrantCount(ctx, "prod", "vectors", "../collections", "")
			return err
		},
		func() error {
			_, err := g.MongoCount(ctx, "prod", "vectors", "creators", "")
			return err
		},
	}
	for i, c := range cases {
		assert.True(t, policy.IsDenied(c()), "case %d", i)
	}
	assert.Empty(t, fake.calls)
	log, _ := s.AuditLog(ctx, 20)
	assert.Len(t, log, len(cases))
}

func TestQdrant_ListCollectionsWithWildcard(t *testing.T) {
	ctx := context.Background()
	g, _, fake, _ := newQdrantGateway(t, store.ModeRead, "*")
	fake.collections = []string{"posts", "creators", "bad/name"}

	names, err := g.QdrantListCollections(ctx, "prod", "vectors")

	require.NoError(t, err)
	assert.Equal(t, []string{"creators", "posts"}, names)
}

func TestQdrant_WriteNeedsWriteModeAnUnlockAndTheCap(t *testing.T) {
	ctx := context.Background()
	g, _, fake, _ := newQdrantGateway(t, store.ModeRead)
	_, err := g.QdrantDelete(ctx, "prod", "vectors", "creators", `{"must": [{"has_id": [1]}]}`)
	assert.ErrorContains(t, err, "read-only")

	g, s, fake, sessions := newQdrantGateway(t, store.ModeWrite)
	_, err = g.QdrantUpsert(ctx, "prod", "vectors", "creators", `[{"id": 1, "vector": [1, 2]}]`)
	assert.ErrorContains(t, err, "dsp unlock prod")
	assert.Empty(t, fake.calls)

	sessions["prod"] = unlock.Session{ID: "sess-q", Environment: "prod", Expires: time.Now().Add(time.Hour)}
	n, err := g.QdrantUpsert(ctx, "prod", "vectors", "creators", `[{"id": 1, "vector": [1, 2], "payload": {"secret": "x"}}, {"id": 2, "vector": [3, 4]}]`)
	require.NoError(t, err)
	assert.Equal(t, int64(2), n)
	log, _ := s.AuditLog(ctx, 1)
	assert.Equal(t, "sess-q", log[0].Session)
	assert.Equal(t, "upsert creators ids=[1,2]", log[0].Statement, "the audit keeps the ids, not vectors or payloads")

	fake.matched = 2
	n, err = g.QdrantSetPayload(ctx, "prod", "vectors", "creators", `{"must": [{"key": "a", "match": {"value": 1}}]}`, `{"status": "done"}`)
	require.NoError(t, err)
	assert.Equal(t, int64(2), n)

	fake.matched = 4
	_, err = g.QdrantDelete(ctx, "prod", "vectors", "creators", `{"must": [{"key": "a", "match": {"value": 1}}]}`)
	assert.True(t, policy.IsDenied(err))
	assert.ErrorContains(t, err, "nothing was written")

	calls := len(fake.calls)
	for _, c := range []func() error{
		func() error { _, err := g.QdrantDelete(ctx, "prod", "vectors", "creators", `{}`); return err },
		func() error {
			_, err := g.QdrantSetPayload(ctx, "prod", "vectors", "creators", `{"must": [{"has_id": [1]}]}`, `{}`)
			return err
		},
		func() error {
			_, err := g.QdrantUpsert(ctx, "prod", "vectors", "invoices", `[{"id": 1, "vector": [1]}]`)
			return err
		},
		func() error {
			_, err := g.QdrantUpsert(ctx, "prod", "vectors", "creators", `[{"id":1,"vector":[1]},{"id":2,"vector":[1]},{"id":3,"vector":[1]},{"id":4,"vector":[1]}]`)
			return err
		},
	} {
		assert.True(t, policy.IsDenied(c()))
	}
	assert.Len(t, fake.calls, calls, "the policy holds even with the environment unlocked")
}
