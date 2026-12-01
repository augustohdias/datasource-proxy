package source

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/augusto/datasource-proxy/internal/store"
)

// Points is a Qdrant read result.
type Points struct {
	Points    []any `json:"points"`
	Truncated bool  `json:"truncated"`
	// NextOffset is the scroll offset of the next page, when there is one.
	NextOffset any `json:"next_offset,omitempty"`
}

// ErrTooManyPoints is returned when a payload change or delete filter matches more points than
// allowed; nothing was written.
type ErrTooManyPoints struct{ Max int64 }

func (e *ErrTooManyPoints) Error() string {
	return fmt.Sprintf("the filter matches more than %d points, the cap: nothing was written", e.Max)
}

// QdrantScroll is a scroll request the gateway built from checked parts.
type QdrantScroll struct {
	Filter        map[string]any
	Offset        any
	PayloadFields []string
	NoPayload     bool
	WithVector    bool
}

// QdrantQuery is a nearest neighbour search by vector or by the vector of a stored point.
type QdrantQuery struct {
	Vector         []float64
	PointID        any
	Using          string
	Filter         map[string]any
	ScoreThreshold float64
	PayloadFields  []string
	NoPayload      bool
	WithVector     bool
}

// maxResponse bounds what the proxy reads from Qdrant before it trims to the call limits.
const maxResponse = 16 << 20

type qdrantClient struct {
	base   string
	apiKey string
	http   *http.Client
}

// QdrantPool keeps one HTTP client per connection, rebuilt when the connection changes.
type QdrantPool struct {
	store   *store.Store
	mu      sync.Mutex
	clients map[int64]*qdrantClient
}

func NewQdrantPool(s *store.Store) *QdrantPool {
	return &QdrantPool{store: s, clients: map[int64]*qdrantClient{}}
}

// Forget drops the client of a connection, so the next call dials with its current settings.
func (p *QdrantPool) Forget(connectionID int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c, ok := p.clients[connectionID]; ok {
		c.http.CloseIdleConnections()
		delete(p.clients, connectionID)
	}
}

func qdrantBase(c store.Connection) string {
	scheme := "https"
	if c.TLS == store.TLSOff {
		scheme = "http"
	}
	return (&url.URL{Scheme: scheme, Host: net.JoinHostPort(c.Host, strconv.Itoa(c.Port))}).String()
}

func (p *QdrantPool) client(ctx context.Context, c store.Connection) (*qdrantClient, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cl, ok := p.clients[c.ID]; ok {
		return cl, nil
	}
	key := ""
	if c.HasSecret {
		var err error
		if key, err = p.store.Secret(ctx, c); err != nil {
			return nil, fmt.Errorf("opening the connection secret: %w", err)
		}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if c.TLS == store.TLSSkipVerify {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	cl := &qdrantClient{base: qdrantBase(c), apiKey: key, http: &http.Client{
		Transport: transport,
		// A redirect would carry the API key elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	p.clients[c.ID] = cl
	return cl, nil
}

// call sends one request and decodes the "result" field of the answer into out.
func (p *QdrantPool) call(ctx context.Context, c store.Connection, method, path string, body, out any, timeout time.Duration) error {
	cl, err := p.client(ctx, c)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, cl.base+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if cl.apiKey != "" {
		req.Header.Set("api-key", cl.apiKey)
	}
	resp, err := cl.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return err
	}
	if len(raw) > maxResponse {
		return errors.New("the Qdrant answer is above 16 MB: narrow the request")
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Status any             `json:"status"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	_ = dec.Decode(&envelope)
	if resp.StatusCode/100 != 2 {
		if envelope.Status != nil {
			return fmt.Errorf("qdrant %d: %v", resp.StatusCode, envelope.Status)
		}
		return fmt.Errorf("qdrant %d", resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	dec = json.NewDecoder(bytes.NewReader(envelope.Result))
	dec.UseNumber()
	return dec.Decode(out)
}

func collectionPath(coll string) string { return "/collections/" + url.PathEscape(coll) }

// Ping checks that the server answers and accepts the API key.
func (p *QdrantPool) Ping(ctx context.Context, c store.Connection) error {
	return p.call(ctx, c, http.MethodGet, "/collections", nil, nil, 10*time.Second)
}

// ListCollections lists every collection of the server.
func (p *QdrantPool) ListCollections(ctx context.Context, c store.Connection) ([]string, error) {
	var res struct {
		Collections []struct {
			Name string `json:"name"`
		} `json:"collections"`
	}
	if err := p.call(ctx, c, http.MethodGet, "/collections", nil, &res, DefaultLimits.Timeout); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(res.Collections))
	for _, col := range res.Collections {
		names = append(names, col.Name)
	}
	return names, nil
}

// CollectionInfo returns what a caller needs to query a collection: the point count, the vector
// configuration and the payload indexes. Cluster and optimizer details are left out.
func (p *QdrantPool) CollectionInfo(ctx context.Context, c store.Connection, coll string) (map[string]any, error) {
	var res struct {
		Status        any `json:"status"`
		PointsCount   any `json:"points_count"`
		PayloadSchema any `json:"payload_schema"`
		Config        struct {
			Params struct {
				Vectors       any `json:"vectors"`
				SparseVectors any `json:"sparse_vectors"`
			} `json:"params"`
		} `json:"config"`
	}
	if err := p.call(ctx, c, http.MethodGet, collectionPath(coll), nil, &res, DefaultLimits.Timeout); err != nil {
		return nil, err
	}
	return map[string]any{
		"collection": coll, "status": res.Status, "points_count": res.PointsCount, "payload_schema": res.PayloadSchema,
		"vectors": res.Config.Params.Vectors, "sparse_vectors": res.Config.Params.SparseVectors,
	}, nil
}

func withPayload(fields []string, none bool) any {
	if none {
		return false
	}
	if len(fields) > 0 {
		return fields
	}
	return true
}

// trim keeps the points within the limits.
func trim(points []any, limits Limits) *Points {
	out := &Points{Points: []any{}}
	size := 0
	for _, pt := range points {
		raw, _ := json.Marshal(pt)
		if len(out.Points) >= limits.MaxRows || size+len(raw) > limits.MaxBytes {
			out.Truncated = true
			break
		}
		size += len(raw)
		out.Points = append(out.Points, pt)
	}
	return out
}

// Scroll pages through the points that match the filter.
func (p *QdrantPool) Scroll(ctx context.Context, c store.Connection, coll string, req QdrantScroll, limits Limits) (*Points, error) {
	body := map[string]any{"limit": limits.MaxRows, "with_payload": withPayload(req.PayloadFields, req.NoPayload), "with_vector": req.WithVector}
	if req.Filter != nil {
		body["filter"] = req.Filter
	}
	if req.Offset != nil {
		body["offset"] = req.Offset
	}
	var res struct {
		Points         []any `json:"points"`
		NextPageOffset any   `json:"next_page_offset"`
	}
	if err := p.call(ctx, c, http.MethodPost, collectionPath(coll)+"/points/scroll", body, &res, limits.Timeout); err != nil {
		return nil, err
	}
	out := trim(res.Points, limits)
	if !out.Truncated {
		out.NextOffset = res.NextPageOffset
	}
	return out, nil
}

// Query finds the nearest points to a vector, or to the vector of a stored point.
func (p *QdrantPool) Query(ctx context.Context, c store.Connection, coll string, req QdrantQuery, limits Limits) (*Points, error) {
	body := map[string]any{"limit": limits.MaxRows, "with_payload": withPayload(req.PayloadFields, req.NoPayload), "with_vector": req.WithVector}
	if req.PointID != nil {
		body["query"] = req.PointID
	} else {
		body["query"] = req.Vector
	}
	if req.Using != "" {
		body["using"] = req.Using
	}
	if req.Filter != nil {
		body["filter"] = req.Filter
	}
	if req.ScoreThreshold != 0 {
		body["score_threshold"] = req.ScoreThreshold
	}
	var res struct {
		Points []any `json:"points"`
	}
	if err := p.call(ctx, c, http.MethodPost, collectionPath(coll)+"/points/query", body, &res, limits.Timeout); err != nil {
		return nil, err
	}
	return trim(res.Points, limits), nil
}

// Count counts the points that match the filter, exactly.
func (p *QdrantPool) Count(ctx context.Context, c store.Connection, coll string, filter map[string]any, timeout time.Duration) (int64, error) {
	body := map[string]any{"exact": true}
	if filter != nil {
		body["filter"] = filter
	}
	var res struct {
		Count int64 `json:"count"`
	}
	err := p.call(ctx, c, http.MethodPost, collectionPath(coll)+"/points/count", body, &res, timeout)
	return res.Count, err
}

// Upsert writes the points the policy accepted (already within the cap) and waits for them.
func (p *QdrantPool) Upsert(ctx context.Context, c store.Connection, coll string, points []any, timeout time.Duration) (int64, error) {
	if err := p.call(ctx, c, http.MethodPut, collectionPath(coll)+"/points?wait=true", map[string]any{"points": points}, nil, timeout); err != nil {
		return 0, err
	}
	return int64(len(points)), nil
}

// boundedPointIDs finds the ids of the points the filter matches, at most max. One more means the
// write would pass the cap, and nothing is written.
func (p *QdrantPool) boundedPointIDs(ctx context.Context, c store.Connection, coll string, filter map[string]any, max int64, timeout time.Duration) ([]any, error) {
	body := map[string]any{"filter": filter, "limit": max + 1, "with_payload": false, "with_vector": false}
	var res struct {
		Points []struct {
			ID any `json:"id"`
		} `json:"points"`
	}
	if err := p.call(ctx, c, http.MethodPost, collectionPath(coll)+"/points/scroll", body, &res, timeout); err != nil {
		return nil, err
	}
	if int64(len(res.Points)) > max {
		return nil, &ErrTooManyPoints{Max: max}
	}
	ids := make([]any, 0, len(res.Points))
	for _, pt := range res.Points {
		ids = append(ids, pt.ID)
	}
	return ids, nil
}

// pinnedFilter keeps the filter and adds the id list, so a point that starts or stops matching in
// between is not touched.
func pinnedFilter(filter map[string]any, ids []any) map[string]any {
	return map[string]any{"must": []any{filter, map[string]any{"has_id": ids}}}
}

// SetPayloadBounded sets payload fields on at most max points and returns how many it touched.
func (p *QdrantPool) SetPayloadBounded(ctx context.Context, c store.Connection, coll string, filter, payload map[string]any, max int64, timeout time.Duration) (int64, error) {
	ids, err := p.boundedPointIDs(ctx, c, coll, filter, max, timeout)
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	body := map[string]any{"payload": payload, "filter": pinnedFilter(filter, ids)}
	if err := p.call(ctx, c, http.MethodPost, collectionPath(coll)+"/points/payload?wait=true", body, nil, timeout); err != nil {
		return 0, err
	}
	return int64(len(ids)), nil
}

// DeleteBounded deletes at most max points and returns how many it targeted.
func (p *QdrantPool) DeleteBounded(ctx context.Context, c store.Connection, coll string, filter map[string]any, max int64, timeout time.Duration) (int64, error) {
	ids, err := p.boundedPointIDs(ctx, c, coll, filter, max, timeout)
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	body := map[string]any{"filter": pinnedFilter(filter, ids)}
	if err := p.call(ctx, c, http.MethodPost, collectionPath(coll)+"/points/delete?wait=true", body, nil, timeout); err != nil {
		return 0, err
	}
	return int64(len(ids)), nil
}
