package gateway

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/augusto/datasource-proxy/internal/policy"
	"github.com/augusto/datasource-proxy/internal/source"
	"github.com/augusto/datasource-proxy/internal/store"
)

// MongoRunner is what the gateway needs from the MongoDB datasource.
type MongoRunner interface {
	ListCollections(ctx context.Context, c store.Connection) ([]string, error)
	Find(ctx context.Context, c store.Connection, coll string, filter, projection, sort bson.D, skip int64, limits source.Limits) (*source.Documents, error)
	Aggregate(ctx context.Context, c store.Connection, coll string, pipeline bson.A, limits source.Limits) (*source.Documents, error)
	Count(ctx context.Context, c store.Connection, coll string, filter bson.D, timeout time.Duration) (int64, error)
	InsertMany(ctx context.Context, c store.Connection, coll string, docs bson.A, timeout time.Duration) (int64, error)
	UpdateBounded(ctx context.Context, c store.Connection, coll string, filter, update bson.D, max int64, timeout time.Duration) (int64, error)
	DeleteBounded(ctx context.Context, c store.Connection, coll string, filter bson.D, max int64, timeout time.Duration) (int64, error)
}

// SampleSize is how many documents mongodb_describe_collection reads to infer the fields.
const SampleSize = 50

// mongoRead resolves a MongoDB source and checks the collection, the shared start of every call.
func (g *Gateway) mongoRead(ctx context.Context, envName, sourceName, coll string) (policy.MongoPolicy, store.EnvSource, store.Connection, error) {
	src, c, err := g.resolve(ctx, envName, sourceName, store.KindMongoDB)
	if err != nil {
		return policy.MongoPolicy{}, src, c, err
	}
	p := policy.NewMongoPolicy(scopeOf(src, c))
	if coll != "" {
		if err := p.CheckCollection(coll); err != nil {
			return p, src, c, err
		}
	}
	return p, src, c, nil
}

func (g *Gateway) readLimits(maxRows int) source.Limits {
	limits := g.limits
	if maxRows > 0 && maxRows < limits.MaxRows {
		limits.MaxRows = maxRows
	}
	return limits
}

func docCount(d *source.Documents) int {
	if d == nil {
		return 0
	}
	return len(d.Documents)
}

// MongoFind runs one find. Filter, projection and sort are Extended JSON objects.
func (g *Gateway) MongoFind(ctx context.Context, envName, sourceName, coll, filter, projection, sortSpec string, skip, maxRows int) (result *source.Documents, err error) {
	started := time.Now()
	statement := fmt.Sprintf("db.%s.find(%s, %s).sort(%s).skip(%d).limit(%d)", coll, orEmpty(filter), orEmpty(projection), orEmpty(sortSpec), skip, maxRows)
	defer func() { g.audit(ctx, envName, sourceName, "mongodb_find", statement, started, docCount(result), err) }()

	p, _, c, err := g.mongoRead(ctx, envName, sourceName, coll)
	if err != nil {
		return nil, err
	}
	f, err := policy.ParseMongoDocument(filter)
	if err != nil {
		return nil, err
	}
	proj, err := policy.ParseMongoDocument(projection)
	if err != nil {
		return nil, err
	}
	s, err := policy.ParseMongoDocument(sortSpec)
	if err != nil {
		return nil, err
	}
	if err := p.CheckFilter(f); err != nil {
		return nil, err
	}
	if err := p.CheckProjection(proj); err != nil {
		return nil, err
	}
	if err := p.CheckProjection(s); err != nil {
		return nil, err
	}
	if skip < 0 {
		return nil, &policy.Denied{Reason: "skip must not be negative"}
	}
	if p.Protects(coll) {
		// Run as a pipeline that hides the protected fields before the filter sees the documents.
		pl := bson.A{bson.D{{Key: "$match", Value: f}}}
		if len(s) > 0 {
			pl = append(pl, bson.D{{Key: "$sort", Value: s}})
		}
		if skip > 0 {
			pl = append(pl, bson.D{{Key: "$skip", Value: skip}})
		}
		if len(proj) > 0 {
			pl = append(pl, bson.D{{Key: "$project", Value: proj}})
		}
		if pl, err = p.Hide(coll, pl); err != nil {
			return nil, err
		}
		return g.mongo.Aggregate(ctx, c, coll, pl, g.readLimits(maxRows))
	}
	return g.mongo.Find(ctx, c, coll, f, proj, s, int64(skip), g.readLimits(maxRows))
}

// MongoAggregate runs one read-only pipeline.
func (g *Gateway) MongoAggregate(ctx context.Context, envName, sourceName, coll, pipeline string, maxRows int) (result *source.Documents, err error) {
	started := time.Now()
	statement := fmt.Sprintf("db.%s.aggregate(%s)", coll, pipeline)
	defer func() {
		g.audit(ctx, envName, sourceName, "mongodb_aggregate", statement, started, docCount(result), err)
	}()

	p, _, c, err := g.mongoRead(ctx, envName, sourceName, coll)
	if err != nil {
		return nil, err
	}
	pl, err := policy.ParseMongoArray(pipeline)
	if err != nil {
		return nil, err
	}
	if err := p.CheckPipeline(pl); err != nil {
		return nil, err
	}
	if pl, err = p.Hide(coll, pl); err != nil {
		return nil, err
	}
	return g.mongo.Aggregate(ctx, c, coll, pl, g.readLimits(maxRows))
}

// MongoCount counts the documents that match a filter.
func (g *Gateway) MongoCount(ctx context.Context, envName, sourceName, coll, filter string) (count int64, err error) {
	started := time.Now()
	statement := fmt.Sprintf("db.%s.countDocuments(%s)", coll, orEmpty(filter))
	defer func() { g.audit(ctx, envName, sourceName, "mongodb_count", statement, started, 0, err) }()

	p, _, c, err := g.mongoRead(ctx, envName, sourceName, coll)
	if err != nil {
		return 0, err
	}
	f, err := policy.ParseMongoDocument(filter)
	if err != nil {
		return 0, err
	}
	if err := p.CheckFilter(f); err != nil {
		return 0, err
	}
	if p.Protects(coll) {
		pl, err := p.Hide(coll, bson.A{bson.D{{Key: "$match", Value: f}}, bson.D{{Key: "$count", Value: "n"}}})
		if err != nil {
			return 0, err
		}
		docs, err := g.mongo.Aggregate(ctx, c, coll, pl, g.limits)
		if err != nil || len(docs.Documents) == 0 {
			return 0, err
		}
		n, _ := docs.Documents[0].(map[string]any)["n"].(float64)
		return int64(n), nil
	}
	return g.mongo.Count(ctx, c, coll, f, g.limits.Timeout)
}

// MongoListCollections lists the collections the environment exposes. A wildcard scope lists the
// database, system collections left out.
func (g *Gateway) MongoListCollections(ctx context.Context, envName, sourceName string) (names []string, err error) {
	started := time.Now()
	defer func() { g.audit(ctx, envName, sourceName, "mongodb_list_collections", "", started, len(names), err) }()

	p, src, c, err := g.mongoRead(ctx, envName, sourceName, "")
	if err != nil {
		return nil, err
	}
	wildcard := false
	for _, o := range src.Objects {
		if o.Name == "*" {
			wildcard = true
			continue
		}
		names = append(names, o.Name)
	}
	if !wildcard {
		return names, nil
	}
	all, err := g.mongo.ListCollections(ctx, c)
	if err != nil {
		return nil, err
	}
	names = names[:0]
	for _, n := range all {
		if p.CheckCollection(n) == nil {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names, nil
}

// FieldView is one field path seen in the sample, with its types and how many documents had it.
type FieldView struct {
	Path  string   `json:"path"`
	Types []string `json:"types"`
	Seen  int      `json:"seen"`
}

type CollectionView struct {
	Collection string      `json:"collection"`
	Sampled    int         `json:"sampled"`
	Fields     []FieldView `json:"fields"`
}

// MongoDescribeCollection infers the fields of a collection from a random sample.
func (g *Gateway) MongoDescribeCollection(ctx context.Context, envName, sourceName, coll string) (view *CollectionView, err error) {
	started := time.Now()
	statement := fmt.Sprintf(`db.%s.aggregate([{"$sample":{"size":%d}}])`, coll, SampleSize)
	defer func() {
		n := 0
		if view != nil {
			n = view.Sampled
		}
		g.audit(ctx, envName, sourceName, "mongodb_describe_collection", statement, started, n, err)
	}()

	p, _, c, err := g.mongoRead(ctx, envName, sourceName, coll)
	if err != nil {
		return nil, err
	}
	pl, err := p.Hide(coll, bson.A{bson.D{{Key: "$sample", Value: bson.D{{Key: "size", Value: SampleSize}}}}})
	if err != nil {
		return nil, err
	}
	docs, err := g.mongo.Aggregate(ctx, c, coll, pl, g.readLimits(SampleSize))
	if err != nil {
		return nil, err
	}
	return describe(coll, docs.Documents), nil
}

func describe(coll string, docs []any) *CollectionView {
	types := map[string]map[string]bool{}
	seen := map[string]int{}
	for _, d := range docs {
		walkFields("", d, 0, func(path, typ string) {
			if types[path] == nil {
				types[path] = map[string]bool{}
			}
			types[path][typ] = true
			seen[path]++
		})
	}
	view := &CollectionView{Collection: coll, Sampled: len(docs), Fields: []FieldView{}}
	for path, ts := range types {
		f := FieldView{Path: path, Seen: seen[path]}
		for t := range ts {
			f.Types = append(f.Types, t)
		}
		sort.Strings(f.Types)
		view.Fields = append(view.Fields, f)
	}
	sort.Slice(view.Fields, func(i, j int) bool { return view.Fields[i].Path < view.Fields[j].Path })
	return view
}

// walkFields reports each field path of a relaxed Extended JSON document, three levels deep. Arrays
// report the types of their items under path[].
func walkFields(prefix string, v any, depth int, report func(path, typ string)) {
	m, ok := v.(map[string]any)
	if !ok {
		return
	}
	for k, child := range m {
		path := k
		if prefix != "" {
			path = prefix + "." + k
		}
		typ := jsonType(child)
		report(path, typ)
		if depth >= 2 {
			continue
		}
		switch typ {
		case "object":
			walkFields(path, child, depth+1, report)
		case "array":
			for _, item := range child.([]any) {
				report(path+"[]", jsonType(item))
				walkFields(path+"[]", item, depth+1, report)
			}
		}
	}
}

func jsonType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case float64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		// Extended JSON wrappers such as {"$oid": ...} or {"$date": ...} name the BSON type.
		if len(x) == 1 {
			for k := range x {
				if strings.HasPrefix(k, "$") {
					return strings.TrimPrefix(k, "$")
				}
			}
		}
		return "object"
	}
	return "unknown"
}

func orEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "{}"
	}
	return s
}

// mongoWrite runs the checks every MongoDB write shares: a source in write mode, an unlocked session,
// a collection in scope. It returns the cap of the environment.
func (g *Gateway) mongoWrite(ctx context.Context, envName, sourceName, coll string, sessionID *string) (policy.MongoPolicy, store.Connection, int64, error) {
	src, c, err := g.resolve(ctx, envName, sourceName, store.KindMongoDB)
	if err != nil {
		return policy.MongoPolicy{}, c, 0, err
	}
	if src.Mode != store.ModeWrite {
		return policy.MongoPolicy{}, c, 0, &policy.Denied{Reason: fmt.Sprintf("source %q is read-only in environment %q", sourceName, envName)}
	}
	session, ok := g.sessions.Active(envName)
	if !ok {
		return policy.MongoPolicy{}, c, 0, g.writeLocked(envName)
	}
	*sessionID = session.ID
	p := policy.NewMongoPolicy(scopeOf(src, c))
	if err := p.CheckCollection(coll); err != nil {
		return p, c, 0, err
	}
	env, err := g.store.EnvironmentByName(ctx, envName)
	if err != nil {
		return p, c, 0, err
	}
	return p, c, int64(env.MaxAffectedRows), nil
}

func capDenial(err error) error {
	var tooMany *source.ErrTooManyDocuments
	if errors.As(err, &tooMany) {
		return &policy.Denied{Reason: err.Error()}
	}
	return err
}

// MongoInsert inserts documents, at most the environment's cap in one call.
func (g *Gateway) MongoInsert(ctx context.Context, envName, sourceName, coll, documents string) (affected int64, err error) {
	started := time.Now()
	sessionID := ""
	statement := fmt.Sprintf("db.%s.insertMany(%s)", coll, documents)
	defer func() {
		g.auditSession(ctx, envName, sourceName, "mongodb_insert", statement, sessionID, started, int(affected), err)
	}()

	p, c, max, err := g.mongoWrite(ctx, envName, sourceName, coll, &sessionID)
	if err != nil {
		return 0, err
	}
	docs, err := policy.ParseMongoArray(documents)
	if err != nil {
		return 0, err
	}
	if err := p.CheckDocuments(docs, int(max)); err != nil {
		return 0, err
	}
	return g.mongo.InsertMany(ctx, c, coll, docs, g.limits.Timeout)
}

// MongoUpdate applies field update operators to the documents the filter matches. A filter that
// matches more documents than the cap writes nothing.
func (g *Gateway) MongoUpdate(ctx context.Context, envName, sourceName, coll, filter, update string) (affected int64, err error) {
	started := time.Now()
	sessionID := ""
	statement := fmt.Sprintf("db.%s.updateMany(%s, %s)", coll, filter, update)
	defer func() {
		g.auditSession(ctx, envName, sourceName, "mongodb_update", statement, sessionID, started, int(affected), err)
	}()

	p, c, max, err := g.mongoWrite(ctx, envName, sourceName, coll, &sessionID)
	if err != nil {
		return 0, err
	}
	f, err := policy.ParseMongoDocument(filter)
	if err != nil {
		return 0, err
	}
	u, err := policy.ParseMongoDocument(update)
	if err != nil {
		return 0, err
	}
	if err := p.CheckWriteFilter(f); err != nil {
		return 0, err
	}
	if err := p.CheckUpdate(u); err != nil {
		return 0, err
	}
	if err := p.CheckWriteReferences(coll, f, u); err != nil {
		return 0, err
	}
	affected, err = g.mongo.UpdateBounded(ctx, c, coll, f, u, max, g.limits.Timeout)
	return affected, capDenial(err)
}

// MongoDelete deletes the documents the filter matches, none if they are more than the cap.
func (g *Gateway) MongoDelete(ctx context.Context, envName, sourceName, coll, filter string) (affected int64, err error) {
	started := time.Now()
	sessionID := ""
	statement := fmt.Sprintf("db.%s.deleteMany(%s)", coll, filter)
	defer func() {
		g.auditSession(ctx, envName, sourceName, "mongodb_delete", statement, sessionID, started, int(affected), err)
	}()

	p, c, max, err := g.mongoWrite(ctx, envName, sourceName, coll, &sessionID)
	if err != nil {
		return 0, err
	}
	f, err := policy.ParseMongoDocument(filter)
	if err != nil {
		return 0, err
	}
	if err := p.CheckWriteFilter(f); err != nil {
		return 0, err
	}
	if err := p.CheckWriteReferences(coll, f); err != nil {
		return 0, err
	}
	affected, err = g.mongo.DeleteBounded(ctx, c, coll, f, max, g.limits.Timeout)
	return affected, capDenial(err)
}
