package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

// These tests run the protection end to end against real servers. Set DSP_TEST_MONGO=host:port and
// DSP_TEST_QDRANT=host:port (with DSP_TEST_QDRANT_KEY) to run them.

func hostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	p, _ := strconv.Atoi(port)
	return host, p
}

func realGateway(t *testing.T, conn store.Connection, secret *string, objects []string, protected []string) (*Gateway, *store.Store) {
	t.Helper()
	ctx := context.Background()
	v, _ := vault.New(bytes.Repeat([]byte{1}, 32))
	s, err := store.Open(filepath.Join(t.TempDir(), "dsp.db"), v)
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })
	id, err := s.SaveConnection(ctx, conn, secret)
	require.NoError(t, err)
	var objs []store.EnvObject
	for _, o := range objects {
		objs = append(objs, store.EnvObject{Name: o})
	}
	_, err = s.SaveEnvironment(ctx, store.Environment{Name: "prod", MaxAffectedRows: 100, Sources: []store.EnvSource{{ConnectionID: id, Mode: store.ModeWrite, Objects: objs, Protected: protected}}})
	require.NoError(t, err)
	sessions := fakeSessions{"prod": unlock.Session{ID: "s", Environment: "prod", Expires: time.Now().Add(time.Hour)}}
	g, err := New(s, &fakeMySQL{}, source.NewMongoPool(s), source.NewQdrantPool(s), sessions)
	require.NoError(t, err)
	return g, s
}

func TestProtected_MongoEndToEnd(t *testing.T) {
	addr := os.Getenv("DSP_TEST_MONGO")
	if addr == "" {
		t.Skip("DSP_TEST_MONGO not set")
	}
	host, port := hostPort(t, addr)
	ctx := context.Background()
	db := "dsp_prot_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	g, _ := realGateway(t, store.Connection{Name: "social", Kind: store.KindMongoDB, Host: host, Port: port, Database: db, TLS: store.TLSOff},
		nil, []string{"creators", "campaigns"}, []string{"creators.email", "creators.contact.phone"})

	_, err := g.MongoInsert(ctx, "prod", "social", "creators", `[{"_id": 1, "name": "ana", "email": "ana@x.com", "contact": {"phone": "11", "city": "SP"}}, {"_id": 2, "name": "bia", "email": "bia@x.com"}]`)
	require.NoError(t, err)
	_, err = g.MongoInsert(ctx, "prod", "social", "campaigns", `[{"_id": 10, "creator": 1}]`)
	require.NoError(t, err)

	asJSON := func(v any) string { b, _ := json.Marshal(v); return string(b) }

	res, err := g.MongoFind(ctx, "prod", "social", "creators", "", "", `{"_id": 1}`, 0, 0)
	require.NoError(t, err)
	require.Len(t, res.Documents, 2)
	assert.NotContains(t, asJSON(res), "@x.com")
	assert.NotContains(t, asJSON(res), `"phone"`)
	assert.Contains(t, asJSON(res), `"city":"SP"`)

	res, err = g.MongoFind(ctx, "prod", "social", "creators", `{"email": {"$regex": "^ana"}}`, "", "", 0, 0)
	require.NoError(t, err)
	assert.Empty(t, res.Documents, "a filter on a hidden field matches nothing")
	n, err := g.MongoCount(ctx, "prod", "social", "creators", `{"email": {"$exists": true}}`)
	require.NoError(t, err)
	assert.Zero(t, n)
	n, err = g.MongoCount(ctx, "prod", "social", "creators", "")
	require.NoError(t, err)
	assert.Equal(t, int64(2), n)

	res, err = g.MongoAggregate(ctx, "prod", "social", "campaigns", `[{"$lookup": {"from": "creators", "localField": "creator", "foreignField": "_id", "as": "c"}}, {"$project": {"r": "$$ROOT"}}]`, 0)
	require.NoError(t, err)
	require.Len(t, res.Documents, 1)
	assert.Contains(t, asJSON(res), `"ana"`)
	assert.NotContains(t, asJSON(res), "@x.com", "joined documents are hidden too")

	res, err = g.MongoAggregate(ctx, "prod", "social", "creators", `[{"$project": {"all": {"$objectToArray": "$$ROOT"}}}]`, 0)
	require.NoError(t, err)
	assert.NotContains(t, asJSON(res), "@x.com")

	view, err := g.MongoDescribeCollection(ctx, "prod", "social", "creators")
	require.NoError(t, err)
	assert.NotContains(t, asJSON(view), "email")

	_, err = g.MongoUpdate(ctx, "prod", "social", "creators", `{"email": "ana@x.com"}`, `{"$set": {"name": "x"}}`)
	assert.True(t, policy.IsDenied(err))
}

func TestProtected_QdrantEndToEnd(t *testing.T) {
	addr := os.Getenv("DSP_TEST_QDRANT")
	if addr == "" {
		t.Skip("DSP_TEST_QDRANT not set")
	}
	host, port := hostPort(t, addr)
	ctx := context.Background()
	key := os.Getenv("DSP_TEST_QDRANT_KEY")
	coll := "dsp_prot_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	g, s := realGateway(t, store.Connection{Name: "vectors", Kind: store.KindQdrant, Host: host, Port: port, TLS: store.TLSOff},
		&key, []string{coll}, []string{coll + ".email"})

	_ = s
	admin := func(method, body string) {
		req, _ := http.NewRequest(method, "http://"+addr+"/collections/"+coll, strings.NewReader(body))
		req.Header.Set("api-key", key)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
	}
	admin(http.MethodPut, `{"vectors": {"size": 2, "distance": "Cosine"}}`)
	t.Cleanup(func() { admin(http.MethodDelete, "") })

	_, err := g.QdrantUpsert(ctx, "prod", "vectors", coll, `[{"id": 1, "vector": [1, 0], "payload": {"name": "ana", "email": "ana@x.com"}}]`)
	require.NoError(t, err)

	asJSON := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	res, err := g.QdrantScroll(ctx, "prod", "vectors", coll, "", QdrantReadOptions{})
	require.NoError(t, err)
	assert.Contains(t, asJSON(res), "ana")
	assert.NotContains(t, asJSON(res), "@x.com")

	res, err = g.QdrantQuery(ctx, "prod", "vectors", coll, []float64{1, 0}, "", "", 0, QdrantReadOptions{})
	require.NoError(t, err)
	assert.NotContains(t, asJSON(res), "@x.com")

	_, err = g.QdrantCount(ctx, "prod", "vectors", coll, `{"must": [{"key": "email", "match": {"value": "ana@x.com"}}]}`)
	assert.True(t, policy.IsDenied(err))
	_, err = g.QdrantScroll(ctx, "prod", "vectors", coll, "", QdrantReadOptions{PayloadFields: []string{"email"}})
	assert.True(t, policy.IsDenied(err))
}
