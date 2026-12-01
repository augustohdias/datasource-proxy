package source

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/augusto/datasource-proxy/internal/store"
	"github.com/augusto/datasource-proxy/internal/vault"
)

func qdrantStore(t *testing.T, c *store.Connection, key string) *store.Store {
	t.Helper()
	v, _ := vault.New(bytes.Repeat([]byte{1}, 32))
	st, err := store.Open(filepath.Join(t.TempDir(), "dsp.db"), v)
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	c.Kind, c.Name = store.KindQdrant, "q"
	id, err := st.SaveConnection(context.Background(), *c, &key)
	require.NoError(t, err)
	*c, err = st.Connection(context.Background(), id)
	require.NoError(t, err)
	return st
}

func TestQdrant_DoesNotFollowRedirects(t *testing.T) {
	var leaked bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = r.Header.Get("api-key") != "" }))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	c := store.Connection{Host: host, Port: p, TLS: store.TLSOff}
	st := qdrantStore(t, &c, "k")

	err := NewQdrantPool(st).Ping(context.Background(), c)

	assert.Error(t, err)
	assert.False(t, leaked, "the API key never follows a redirect")
}

// TestQdrantPool_AgainstAServer runs with DSP_TEST_QDRANT=host:port and DSP_TEST_QDRANT_KEY, e.g.:
//
//	docker run --rm -d -p 6333:6333 -e QDRANT__SERVICE__API_KEY=test qdrant/qdrant
func TestQdrantPool_AgainstAServer(t *testing.T) {
	addr := os.Getenv("DSP_TEST_QDRANT")
	if addr == "" {
		t.Skip("DSP_TEST_QDRANT not set")
	}
	host, portText, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	port, _ := strconv.Atoi(portText)
	ctx := context.Background()
	c := store.Connection{Host: host, Port: port, TLS: store.TLSOff}
	st := qdrantStore(t, &c, os.Getenv("DSP_TEST_QDRANT_KEY"))
	p := NewQdrantPool(st)
	require.NoError(t, p.Ping(ctx, c))

	coll := "dsp_test_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	require.NoError(t, p.call(ctx, c, http.MethodPut, collectionPath(coll), map[string]any{"vectors": map[string]any{"size": 2, "distance": "Cosine"}}, nil, time.Minute))
	defer p.call(context.Background(), c, http.MethodDelete, collectionPath(coll), nil, nil, time.Minute)

	var points []any
	for i := range 10 {
		points = append(points, map[string]any{"id": i + 1, "vector": []float64{float64(i + 1), 1}, "payload": map[string]any{"even": i%2 == 0, "n": i}})
	}
	n, err := p.Upsert(ctx, c, coll, points, time.Minute)
	require.NoError(t, err)
	assert.Equal(t, int64(10), n)

	names, err := p.ListCollections(ctx, c)
	require.NoError(t, err)
	assert.Contains(t, names, coll)

	info, err := p.CollectionInfo(ctx, c, coll)
	require.NoError(t, err)
	assert.EqualValues(t, "10", info["points_count"].(json.Number).String())

	even := map[string]any{"must": []any{map[string]any{"key": "even", "match": map[string]any{"value": true}}}}
	limits := Limits{MaxRows: 3, MaxBytes: 1 << 20, Timeout: 10 * time.Second}
	page, err := p.Scroll(ctx, c, coll, QdrantScroll{Filter: even, PayloadFields: []string{"n"}}, limits)
	require.NoError(t, err)
	assert.Len(t, page.Points, 3)
	assert.NotNil(t, page.NextOffset)

	hits, err := p.Query(ctx, c, coll, QdrantQuery{Vector: []float64{1, 1}}, limits)
	require.NoError(t, err)
	assert.Len(t, hits.Points, 3)
	hits, err = p.Query(ctx, c, coll, QdrantQuery{PointID: json.Number("1"), Filter: even}, limits)
	require.NoError(t, err)
	assert.NotEmpty(t, hits.Points)

	count, err := p.Count(ctx, c, coll, even, time.Minute)
	require.NoError(t, err)
	assert.Equal(t, int64(5), count)

	_, err = p.SetPayloadBounded(ctx, c, coll, even, map[string]any{"x": 1}, 4, time.Minute)
	assert.ErrorAs(t, err, new(*ErrTooManyPoints))
	marked := map[string]any{"must": []any{map[string]any{"key": "x", "match": map[string]any{"value": 1}}}}
	count, _ = p.Count(ctx, c, coll, marked, time.Minute)
	assert.Zero(t, count, "above the cap nothing is written")

	n, err = p.SetPayloadBounded(ctx, c, coll, even, map[string]any{"x": 1}, 5, time.Minute)
	require.NoError(t, err)
	assert.Equal(t, int64(5), n)
	count, _ = p.Count(ctx, c, coll, marked, time.Minute)
	assert.Equal(t, int64(5), count)

	n, err = p.DeleteBounded(ctx, c, coll, marked, 5, time.Minute)
	require.NoError(t, err)
	assert.Equal(t, int64(5), n)
	count, _ = p.Count(ctx, c, coll, nil, time.Minute)
	assert.Equal(t, int64(5), count)

	bad := c
	bad.ID = c.ID + 100
	p.clients[bad.ID] = &qdrantClient{base: qdrantBase(c), apiKey: "wrong", http: http.DefaultClient}
	assert.Error(t, p.Ping(ctx, bad), "a wrong API key is refused")
}
