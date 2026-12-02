package source

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/augusto/datasource-proxy/internal/store"
	"github.com/augusto/datasource-proxy/internal/vault"
)

func TestMongoURI_KeepsCredentialsOut(t *testing.T) {
	uri, auth, err := mongoURI(store.Connection{Host: "db.local", Port: 27017, Database: "social", TLS: store.TLSSkipVerify, Options: "authSource=admin&replicaSet=rs0"})
	require.NoError(t, err)
	assert.Equal(t, "mongodb://db.local:27017/social?replicaSet=rs0&tls=true&tlsInsecure=true", uri)
	assert.Equal(t, "admin", auth.Get("authSource"))

	uri, auth, err = mongoURI(store.Connection{Host: "cluster.example.net", Port: 0, Database: "social", TLS: store.TLSVerify})
	require.NoError(t, err)
	assert.Equal(t, "mongodb+srv://cluster.example.net/social?tls=true", uri)
	assert.Equal(t, "admin", auth.Get("authSource"), "an SRV host keeps its users in admin, as Atlas does")

	_, auth, _ = mongoURI(store.Connection{Host: "db.local", Port: 27017, Database: "social", TLS: store.TLSOff})
	assert.Equal(t, "social", auth.Get("authSource"))
}

// TestMongoPool_AgainstAServer runs with DSP_TEST_MONGO=host:port, e.g. a throwaway container:
//
//	docker run --rm -d -p 27017:27017 mongo:7
func TestMongoPool_AgainstAServer(t *testing.T) {
	addr := os.Getenv("DSP_TEST_MONGO")
	if addr == "" {
		t.Skip("DSP_TEST_MONGO not set")
	}
	host, portText, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	port, _ := strconv.Atoi(portText)

	ctx := context.Background()
	v, _ := vault.New(bytes.Repeat([]byte{1}, 32))
	st, err := store.Open(filepath.Join(t.TempDir(), "dsp.db"), v)
	require.NoError(t, err)
	defer st.Close()
	db := "dsp_test_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	c := store.Connection{ID: 1, Kind: store.KindMongoDB, Host: host, Port: port, Database: db, TLS: store.TLSOff}

	p := NewMongoPool(st)
	defer p.Forget(c.ID)
	require.NoError(t, p.Ping(ctx, c))
	cl, _ := p.client(ctx, c)
	defer cl.Database(db).Drop(context.Background())

	var docs bson.A
	for i := range 10 {
		docs = append(docs, bson.D{{Key: "n", Value: i}, {Key: "even", Value: i%2 == 0}})
	}
	n, err := p.InsertMany(ctx, c, "items", docs, time.Minute)
	require.NoError(t, err)
	assert.Equal(t, int64(10), n)

	names, err := p.ListCollections(ctx, c)
	require.NoError(t, err)
	assert.Equal(t, []string{"items"}, names)

	limits := Limits{MaxRows: 3, MaxBytes: 1 << 20, Timeout: 10 * time.Second}
	res, err := p.Find(ctx, c, "items", bson.D{}, bson.D{{Key: "_id", Value: 0}}, bson.D{{Key: "n", Value: 1}}, 1, limits)
	require.NoError(t, err)
	assert.True(t, res.Truncated)
	require.Len(t, res.Documents, 3)
	assert.Equal(t, map[string]any{"n": 1.0, "even": false}, res.Documents[0])

	res, err = p.Aggregate(ctx, c, "items", bson.A{bson.D{{Key: "$group", Value: bson.D{{Key: "_id", Value: "$even"}, {Key: "c", Value: bson.D{{Key: "$sum", Value: 1}}}}}}}, limits)
	require.NoError(t, err)
	assert.Len(t, res.Documents, 2)
	assert.False(t, res.Truncated)

	count, err := p.Count(ctx, c, "items", bson.D{{Key: "even", Value: true}}, time.Minute)
	require.NoError(t, err)
	assert.Equal(t, int64(5), count)

	_, err = p.UpdateBounded(ctx, c, "items", bson.D{{Key: "even", Value: true}}, bson.D{{Key: "$set", Value: bson.D{{Key: "x", Value: 1}}}}, 4, time.Minute)
	assert.ErrorAs(t, err, new(*ErrTooManyDocuments))
	count, _ = p.Count(ctx, c, "items", bson.D{{Key: "x", Value: 1}}, time.Minute)
	assert.Zero(t, count, "above the cap nothing is written")

	n, err = p.UpdateBounded(ctx, c, "items", bson.D{{Key: "even", Value: true}}, bson.D{{Key: "$set", Value: bson.D{{Key: "x", Value: 1}}}}, 5, time.Minute)
	require.NoError(t, err)
	assert.Equal(t, int64(5), n)

	_, err = p.DeleteBounded(ctx, c, "items", bson.D{{Key: "n", Value: bson.D{{Key: "$gte", Value: 0}}}}, 9, time.Minute)
	assert.ErrorAs(t, err, new(*ErrTooManyDocuments))
	n, err = p.DeleteBounded(ctx, c, "items", bson.D{{Key: "even", Value: false}}, 5, time.Minute)
	require.NoError(t, err)
	assert.Equal(t, int64(5), n)
	count, _ = p.Count(ctx, c, "items", bson.D{}, time.Minute)
	assert.Equal(t, int64(5), count)
}
