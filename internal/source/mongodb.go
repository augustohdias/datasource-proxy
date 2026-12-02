package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/augusto/datasource-proxy/internal/store"
)

// Documents is a MongoDB read result in relaxed Extended JSON.
type Documents struct {
	Documents []any `json:"documents"`
	Truncated bool  `json:"truncated"`
}

// ErrTooManyDocuments is returned when an update or delete filter matches more documents than allowed;
// nothing was written.
type ErrTooManyDocuments struct{ Max int64 }

func (e *ErrTooManyDocuments) Error() string {
	return fmt.Sprintf("the filter matches more than %d documents, the cap: nothing was written", e.Max)
}

// MongoPool keeps one client per connection, rebuilt when the connection changes.
type MongoPool struct {
	store   *store.Store
	mu      sync.Mutex
	clients map[int64]*mongo.Client
}

func NewMongoPool(s *store.Store) *MongoPool {
	return &MongoPool{store: s, clients: map[int64]*mongo.Client{}}
}

// Forget closes the client of a connection, so the next call dials with its current settings.
func (p *MongoPool) Forget(connectionID int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c, ok := p.clients[connectionID]; ok {
		_ = c.Disconnect(context.Background())
		delete(p.clients, connectionID)
	}
}

// mongoURI builds the URI without credentials: they go in the client options, never in a string
// that could reach a log. Port 0 means a mongodb+srv lookup of the host.
func mongoURI(c store.Connection) (string, url.Values, error) {
	q, err := url.ParseQuery(c.Options)
	if err != nil {
		return "", nil, err
	}
	switch c.TLS {
	case store.TLSVerify:
		q.Set("tls", "true")
	case store.TLSSkipVerify:
		q.Set("tls", "true")
		q.Set("tlsInsecure", "true")
	default:
		q.Set("tls", "false")
	}
	u := url.URL{Scheme: "mongodb", Host: net.JoinHostPort(c.Host, strconv.Itoa(c.Port)), Path: "/" + c.Database}
	if strings.Contains(c.Host, ",") {
		u.Host = c.Host // a seed list, already "host:port,host:port"
	}
	if c.Port == 0 {
		u.Scheme, u.Host = "mongodb+srv", c.Host
	}
	// Without an authSource the user lives in the database, except on SRV hosts: Atlas and the
	// like publish authSource=admin in the TXT record, which the explicit credential would override.
	authSource := q.Get("authSource")
	if authSource == "" {
		authSource = c.Database
		if c.Port == 0 {
			authSource = "admin"
		}
	}
	mechanism := q.Get("authMechanism")
	q.Del("authSource")
	q.Del("authMechanism")
	u.RawQuery = q.Encode()
	return u.String(), url.Values{"authSource": {authSource}, "authMechanism": {mechanism}}, nil
}

func (p *MongoPool) client(ctx context.Context, c store.Connection) (*mongo.Client, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cl, ok := p.clients[c.ID]; ok {
		return cl, nil
	}
	uri, auth, err := mongoURI(c)
	if err != nil {
		return nil, err
	}
	opts := options.Client().ApplyURI(uri).SetConnectTimeout(10 * time.Second).SetServerSelectionTimeout(10 * time.Second).SetMaxPoolSize(4)
	if c.Username != "" {
		password, err := p.store.Secret(ctx, c)
		if err != nil {
			return nil, fmt.Errorf("opening the connection secret: %w", err)
		}
		opts.SetAuth(options.Credential{Username: c.Username, Password: password, AuthSource: auth.Get("authSource"), AuthMechanism: auth.Get("authMechanism")})
	}
	cl, err := mongo.Connect(opts)
	if err != nil {
		return nil, err
	}
	p.clients[c.ID] = cl
	return cl, nil
}

func (p *MongoPool) collection(ctx context.Context, c store.Connection, name string) (*mongo.Collection, error) {
	cl, err := p.client(ctx, c)
	if err != nil {
		return nil, err
	}
	if c.Database == "" {
		return nil, errors.New("the connection has no database")
	}
	return cl.Database(c.Database).Collection(name), nil
}

// Ping checks that the connection dials and authenticates.
func (p *MongoPool) Ping(ctx context.Context, c store.Connection) error {
	cl, err := p.client(ctx, c)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return cl.Database(c.Database).RunCommand(ctx, bson.D{{Key: "ping", Value: 1}}).Err()
}

// ListCollections lists the collections of the connection's database, system collections left out.
func (p *MongoPool) ListCollections(ctx context.Context, c store.Connection) ([]string, error) {
	cl, err := p.client(ctx, c)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, DefaultLimits.Timeout)
	defer cancel()
	filter := bson.D{{Key: "name", Value: bson.D{{Key: "$not", Value: bson.Regex{Pattern: `^system\.`}}}}}
	return cl.Database(c.Database).ListCollectionNames(ctx, filter, options.ListCollections().SetNameOnly(true))
}

// Find runs a find with the limits; it reads one document past the cap to tell a truncated result.
func (p *MongoPool) Find(ctx context.Context, c store.Connection, coll string, filter, projection, sort bson.D, skip int64, limits Limits) (*Documents, error) {
	col, err := p.collection(ctx, c, coll)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, limits.Timeout)
	defer cancel()
	opts := options.Find().SetLimit(int64(limits.MaxRows) + 1)
	if len(projection) > 0 {
		opts.SetProjection(projection)
	}
	if len(sort) > 0 {
		opts.SetSort(sort)
	}
	if skip > 0 {
		opts.SetSkip(skip)
	}
	cur, err := col.Find(ctx, filter, opts)
	if err != nil {
		return nil, err
	}
	return drain(ctx, cur, limits)
}

// Aggregate runs a pipeline the policy accepted, with a $limit appended so the server stops early.
func (p *MongoPool) Aggregate(ctx context.Context, c store.Connection, coll string, pipeline bson.A, limits Limits) (*Documents, error) {
	col, err := p.collection(ctx, c, coll)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, limits.Timeout)
	defer cancel()
	bounded := append(append(bson.A{}, pipeline...), bson.D{{Key: "$limit", Value: limits.MaxRows + 1}})
	cur, err := col.Aggregate(ctx, bounded, options.Aggregate().SetAllowDiskUse(false))
	if err != nil {
		return nil, err
	}
	return drain(ctx, cur, limits)
}

func drain(ctx context.Context, cur *mongo.Cursor, limits Limits) (*Documents, error) {
	defer cur.Close(context.Background())
	out := &Documents{Documents: []any{}}
	size := 0
	for cur.Next(ctx) {
		if len(out.Documents) >= limits.MaxRows || size >= limits.MaxBytes {
			out.Truncated = true
			break
		}
		raw, err := bson.MarshalExtJSON(cur.Current, false, false)
		if err != nil {
			return nil, err
		}
		size += len(raw)
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		out.Documents = append(out.Documents, doc)
	}
	return out, cur.Err()
}

// Count counts the documents that match the filter.
func (p *MongoPool) Count(ctx context.Context, c store.Connection, coll string, filter bson.D, timeout time.Duration) (int64, error) {
	col, err := p.collection(ctx, c, coll)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return col.CountDocuments(ctx, filter, options.Count())
}

// InsertMany inserts the documents the policy accepted (already within the cap).
func (p *MongoPool) InsertMany(ctx context.Context, c store.Connection, coll string, docs bson.A, timeout time.Duration) (int64, error) {
	col, err := p.collection(ctx, c, coll)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := col.InsertMany(ctx, docs)
	if res != nil {
		return int64(len(res.InsertedIDs)), err
	}
	return 0, err
}

// boundedIDs finds the _id of the documents the filter matches, at most max. One more means the
// write would pass the cap, and nothing is written.
func boundedIDs(ctx context.Context, col *mongo.Collection, filter bson.D, max int64) (bson.A, error) {
	cur, err := col.Find(ctx, filter, options.Find().SetProjection(bson.D{{Key: "_id", Value: 1}}).SetLimit(max+1))
	if err != nil {
		return nil, err
	}
	defer cur.Close(context.Background())
	var ids bson.A
	for cur.Next(ctx) {
		ids = append(ids, cur.Current.Lookup("_id"))
	}
	if err := cur.Err(); err != nil {
		return nil, err
	}
	if int64(len(ids)) > max {
		return nil, &ErrTooManyDocuments{Max: max}
	}
	return ids, nil
}

// pinned keeps the filter and adds the _id list: a document that starts to match after the count is
// not touched, and one that stopped matching is not touched either. No transaction is needed.
func pinned(filter bson.D, ids bson.A) bson.D {
	return bson.D{{Key: "$and", Value: bson.A{filter, bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: ids}}}}}}}
}

// UpdateBounded applies the update to at most max documents and returns how many changed.
func (p *MongoPool) UpdateBounded(ctx context.Context, c store.Connection, coll string, filter, update bson.D, max int64, timeout time.Duration) (int64, error) {
	col, err := p.collection(ctx, c, coll)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ids, err := boundedIDs(ctx, col, filter, max)
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	res, err := col.UpdateMany(ctx, pinned(filter, ids), update)
	if err != nil {
		return 0, err
	}
	return res.ModifiedCount, nil
}

// DeleteBounded deletes at most max documents and returns how many went.
func (p *MongoPool) DeleteBounded(ctx context.Context, c store.Connection, coll string, filter bson.D, max int64, timeout time.Duration) (int64, error) {
	col, err := p.collection(ctx, c, coll)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ids, err := boundedIDs(ctx, col, filter, max)
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	res, err := col.DeleteMany(ctx, pinned(filter, ids))
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}
