package gateway

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/augusto/datasource-proxy/internal/policy"
	"github.com/augusto/datasource-proxy/internal/source"
	"github.com/augusto/datasource-proxy/internal/store"
)

// QdrantRunner is what the gateway needs from the Qdrant datasource.
type QdrantRunner interface {
	ListCollections(ctx context.Context, c store.Connection) ([]string, error)
	CollectionInfo(ctx context.Context, c store.Connection, coll string) (map[string]any, error)
	Scroll(ctx context.Context, c store.Connection, coll string, req source.QdrantScroll, limits source.Limits) (*source.Points, error)
	Query(ctx context.Context, c store.Connection, coll string, req source.QdrantQuery, limits source.Limits) (*source.Points, error)
	Count(ctx context.Context, c store.Connection, coll string, filter map[string]any, timeout time.Duration) (int64, error)
	Upsert(ctx context.Context, c store.Connection, coll string, points []any, timeout time.Duration) (int64, error)
	SetPayloadBounded(ctx context.Context, c store.Connection, coll string, filter, payload map[string]any, max int64, timeout time.Duration) (int64, error)
	DeleteBounded(ctx context.Context, c store.Connection, coll string, filter map[string]any, max int64, timeout time.Duration) (int64, error)
}

// MaxVectorSize bounds a query vector.
const MaxVectorSize = 65536

// QdrantReadOptions are the parts of a scroll or a query that shape the answer.
type QdrantReadOptions struct {
	Filter        string
	PayloadFields []string
	NoPayload     bool
	WithVector    bool
	MaxRows       int
}

func (g *Gateway) qdrantRead(ctx context.Context, envName, sourceName, coll string) (policy.QdrantPolicy, store.EnvSource, store.Connection, error) {
	src, c, err := g.resolve(ctx, envName, sourceName, store.KindQdrant)
	if err != nil {
		return policy.QdrantPolicy{}, src, c, err
	}
	p := policy.NewQdrantPolicy(scopeOf(src, c))
	if coll != "" {
		if err := p.CheckCollection(coll); err != nil {
			return p, src, c, err
		}
	}
	return p, src, c, nil
}

// readFilter parses and checks the filter and the payload fields of a read, and returns the
// with_payload value that keeps protected fields out.
func readFilter(p policy.QdrantPolicy, coll string, opts QdrantReadOptions) (map[string]any, any, error) {
	f, err := policy.ParseQdrantObject(opts.Filter)
	if err != nil {
		return nil, nil, err
	}
	if err := p.CheckFilter(f); err != nil {
		return nil, nil, err
	}
	if err := p.CheckFilterReferences(coll, f); err != nil {
		return nil, nil, err
	}
	if err := p.CheckPayloadFields(opts.PayloadFields); err != nil {
		return nil, nil, err
	}
	payload, err := p.Payload(coll, opts.PayloadFields, opts.NoPayload)
	return f, payload, err
}

func pointCount(p *source.Points) int {
	if p == nil {
		return 0
	}
	return len(p.Points)
}

func readStatement(op, coll string, opts QdrantReadOptions, extra string) string {
	return fmt.Sprintf("%s %s filter=%s payload=%v no_payload=%t vector=%t limit=%d%s", op, coll, orEmpty(opts.Filter), opts.PayloadFields, opts.NoPayload, opts.WithVector, opts.MaxRows, extra)
}

// QdrantListCollections lists the collections the environment exposes. A wildcard scope lists the
// server, names the policy would refuse left out.
func (g *Gateway) QdrantListCollections(ctx context.Context, envName, sourceName string) (names []string, err error) {
	started := time.Now()
	defer func() { g.audit(ctx, envName, sourceName, "qdrant_list_collections", "", started, len(names), err) }()

	p, src, c, err := g.qdrantRead(ctx, envName, sourceName, "")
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
	all, err := g.qdrant.ListCollections(ctx, c)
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

// QdrantDescribeCollection returns the point count, the vectors and the payload indexes.
func (g *Gateway) QdrantDescribeCollection(ctx context.Context, envName, sourceName, coll string) (info map[string]any, err error) {
	started := time.Now()
	defer func() { g.audit(ctx, envName, sourceName, "qdrant_describe_collection", "GET "+coll, started, 0, err) }()

	_, _, c, err := g.qdrantRead(ctx, envName, sourceName, coll)
	if err != nil {
		return nil, err
	}
	return g.qdrant.CollectionInfo(ctx, c, coll)
}

// QdrantScroll pages through the points that match a filter. offset is the next_offset of the
// previous page.
func (g *Gateway) QdrantScroll(ctx context.Context, envName, sourceName, coll, offset string, opts QdrantReadOptions) (result *source.Points, err error) {
	started := time.Now()
	defer func() {
		g.audit(ctx, envName, sourceName, "qdrant_scroll", readStatement("scroll", coll, opts, " offset="+offset), started, pointCount(result), err)
	}()

	p, _, c, err := g.qdrantRead(ctx, envName, sourceName, coll)
	if err != nil {
		return nil, err
	}
	f, payload, err := readFilter(p, coll, opts)
	if err != nil {
		return nil, err
	}
	req := source.QdrantScroll{Filter: f, WithPayload: payload, WithVector: opts.WithVector}
	if offset != "" {
		if req.Offset, err = policy.QdrantPointID(offset); err != nil {
			return nil, err
		}
	}
	return g.qdrant.Scroll(ctx, c, coll, req, g.readLimits(opts.MaxRows))
}

// QdrantQuery finds the nearest points to a vector, or to a stored point given by its id.
func (g *Gateway) QdrantQuery(ctx context.Context, envName, sourceName, coll string, vector []float64, pointID, using string, scoreThreshold float64, opts QdrantReadOptions) (result *source.Points, err error) {
	started := time.Now()
	by := fmt.Sprintf(" vector[%d]", len(vector))
	if pointID != "" {
		by = " point=" + pointID
	}
	defer func() {
		g.audit(ctx, envName, sourceName, "qdrant_query", readStatement("query", coll, opts, by+" using="+using), started, pointCount(result), err)
	}()

	p, _, c, err := g.qdrantRead(ctx, envName, sourceName, coll)
	if err != nil {
		return nil, err
	}
	f, payload, err := readFilter(p, coll, opts)
	if err != nil {
		return nil, err
	}
	req := source.QdrantQuery{Using: using, Filter: f, ScoreThreshold: scoreThreshold, WithPayload: payload, WithVector: opts.WithVector}
	switch {
	case (len(vector) == 0) == (pointID == ""):
		return nil, &policy.Denied{Reason: "give exactly one of vector or point_id"}
	case pointID != "":
		if req.PointID, err = policy.QdrantPointID(pointID); err != nil {
			return nil, err
		}
	default:
		if len(vector) > MaxVectorSize {
			return nil, &policy.Denied{Reason: fmt.Sprintf("the vector is above %d dimensions", MaxVectorSize)}
		}
		for _, x := range vector {
			if math.IsNaN(x) || math.IsInf(x, 0) {
				return nil, &policy.Denied{Reason: "the vector holds a value that is not a finite number"}
			}
		}
		req.Vector = vector
	}
	if strings.ContainsAny(using, "/?#") {
		return nil, &policy.Denied{Reason: "invalid vector name"}
	}
	return g.qdrant.Query(ctx, c, coll, req, g.readLimits(opts.MaxRows))
}

// QdrantCount counts the points that match a filter.
func (g *Gateway) QdrantCount(ctx context.Context, envName, sourceName, coll, filter string) (count int64, err error) {
	started := time.Now()
	defer func() {
		g.audit(ctx, envName, sourceName, "qdrant_count", "count "+coll+" filter="+orEmpty(filter), started, 0, err)
	}()

	p, _, c, err := g.qdrantRead(ctx, envName, sourceName, coll)
	if err != nil {
		return 0, err
	}
	f, _, err := readFilter(p, coll, QdrantReadOptions{Filter: filter})
	if err != nil {
		return 0, err
	}
	return g.qdrant.Count(ctx, c, coll, f, g.limits.Timeout)
}

// qdrantWrite runs the checks every Qdrant write shares: a source in write mode, an unlocked session,
// a collection in scope. It returns the cap of the environment.
func (g *Gateway) qdrantWrite(ctx context.Context, envName, sourceName, coll string, sessionID *string) (policy.QdrantPolicy, store.Connection, int64, error) {
	src, c, err := g.resolve(ctx, envName, sourceName, store.KindQdrant)
	if err != nil {
		return policy.QdrantPolicy{}, c, 0, err
	}
	if src.Mode != store.ModeWrite {
		return policy.QdrantPolicy{}, c, 0, &policy.Denied{Reason: fmt.Sprintf("source %q is read-only in environment %q", sourceName, envName)}
	}
	session, ok := g.sessions.Active(envName)
	if !ok {
		return policy.QdrantPolicy{}, c, 0, g.writeLocked(envName)
	}
	*sessionID = session.ID
	p := policy.NewQdrantPolicy(scopeOf(src, c))
	if err := p.CheckCollection(coll); err != nil {
		return p, c, 0, err
	}
	env, err := g.store.EnvironmentByName(ctx, envName)
	if err != nil {
		return p, c, 0, err
	}
	return p, c, int64(env.MaxAffectedRows), nil
}

func pointCapDenial(err error) error {
	var tooMany *source.ErrTooManyPoints
	if errors.As(err, &tooMany) {
		return &policy.Denied{Reason: err.Error()}
	}
	return err
}

// QdrantUpsert writes points, at most the environment's cap in one call. A point with an existing id
// is replaced. The audit keeps the ids, not the vectors.
func (g *Gateway) QdrantUpsert(ctx context.Context, envName, sourceName, coll, points string) (affected int64, err error) {
	started := time.Now()
	sessionID := ""
	statement := "upsert " + coll
	defer func() {
		g.auditSession(ctx, envName, sourceName, "qdrant_upsert", statement, sessionID, started, int(affected), err)
	}()

	p, c, max, err := g.qdrantWrite(ctx, envName, sourceName, coll, &sessionID)
	if err != nil {
		return 0, err
	}
	pts, err := policy.ParseQdrantArray(points)
	if err != nil {
		return 0, err
	}
	if err := p.CheckPoints(pts, int(max)); err != nil {
		return 0, err
	}
	ids := make([]string, 0, len(pts))
	for _, pt := range pts {
		ids = append(ids, fmt.Sprint(pt.(map[string]any)["id"]))
	}
	statement = fmt.Sprintf("upsert %s ids=[%s]", coll, strings.Join(ids, ","))
	return g.qdrant.Upsert(ctx, c, coll, pts, g.limits.Timeout)
}

// QdrantSetPayload sets payload fields on the points a filter matches. A filter that matches more
// points than the cap writes nothing.
func (g *Gateway) QdrantSetPayload(ctx context.Context, envName, sourceName, coll, filter, payload string) (affected int64, err error) {
	started := time.Now()
	sessionID := ""
	statement := fmt.Sprintf("set_payload %s filter=%s payload=%s", coll, filter, payload)
	defer func() {
		g.auditSession(ctx, envName, sourceName, "qdrant_set_payload", statement, sessionID, started, int(affected), err)
	}()

	p, c, max, err := g.qdrantWrite(ctx, envName, sourceName, coll, &sessionID)
	if err != nil {
		return 0, err
	}
	f, err := policy.ParseQdrantObject(filter)
	if err != nil {
		return 0, err
	}
	if err := p.CheckWriteFilter(f); err != nil {
		return 0, err
	}
	pl, err := policy.ParseQdrantObject(payload)
	if err != nil {
		return 0, err
	}
	if err := p.CheckPayload(pl); err != nil {
		return 0, err
	}
	if err := p.CheckFilterReferences(coll, f); err != nil {
		return 0, err
	}
	if err := p.CheckPayloadReferences(coll, pl); err != nil {
		return 0, err
	}
	affected, err = g.qdrant.SetPayloadBounded(ctx, c, coll, f, pl, max, g.limits.Timeout)
	return affected, pointCapDenial(err)
}

// QdrantDelete deletes the points a filter matches, none if they are more than the cap.
func (g *Gateway) QdrantDelete(ctx context.Context, envName, sourceName, coll, filter string) (affected int64, err error) {
	started := time.Now()
	sessionID := ""
	statement := fmt.Sprintf("delete %s filter=%s", coll, filter)
	defer func() {
		g.auditSession(ctx, envName, sourceName, "qdrant_delete", statement, sessionID, started, int(affected), err)
	}()

	p, c, max, err := g.qdrantWrite(ctx, envName, sourceName, coll, &sessionID)
	if err != nil {
		return 0, err
	}
	f, err := policy.ParseQdrantObject(filter)
	if err != nil {
		return 0, err
	}
	if err := p.CheckWriteFilter(f); err != nil {
		return 0, err
	}
	if err := p.CheckFilterReferences(coll, f); err != nil {
		return 0, err
	}
	affected, err = g.qdrant.DeleteBounded(ctx, c, coll, f, max, g.limits.Timeout)
	return affected, pointCapDenial(err)
}
