package policy

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func qdrantPolicy() QdrantPolicy {
	return NewQdrantPolicy(NewScope("", []string{"creators", "posts"}))
}

func TestQdrant_CheckCollection(t *testing.T) {
	p := qdrantPolicy()
	assert.NoError(t, p.CheckCollection("Creators"))
	assert.True(t, IsDenied(p.CheckCollection("invoices")))
	for _, bad := range []string{"", "..", "a/b", "../collections", "a?b", ".hidden"} {
		assert.True(t, IsDenied(NewQdrantPolicy(NewScope("", []string{"*"})).CheckCollection(bad)), bad)
	}
}

func TestQdrant_Filter(t *testing.T) {
	p := qdrantPolicy()
	allowed := []string{
		``,
		`{}`,
		`{"must": [{"key": "country", "match": {"value": "BR"}}, {"key": "followers", "range": {"gte": 1000}}]}`,
		`{"should": {"key": "tags", "match": {"any": ["a", "b"]}}, "must_not": [{"is_empty": {"key": "bio"}}]}`,
		`{"must": [{"has_id": [1, "5c56c793-69f3-4fbf-87e6-c4bf54c28c26"]}, {"has_vector": "image"}]}`,
		`{"must": [{"nested": {"key": "posts", "filter": {"must": [{"key": "likes", "range": {"gt": 5}}]}}}]}`,
		`{"must": [{"should": [{"key": "a", "match": {"value": 1}}]}]}`,
		`{"min_should": {"conditions": [{"key": "a", "match": {"text": "x"}}], "min_count": 1}}`,
		`{"must": [{"key": "loc", "geo_radius": {"center": {"lat": -23.5, "lon": -46.6}, "radius": 1000}}]}`,
		`{"must": [{"key": "at", "datetime_range": {"gte": "2026-01-01T00:00:00Z"}}]}`,
	}
	for _, text := range allowed {
		f, err := ParseQdrantObject(text)
		require.NoError(t, err, text)
		assert.NoError(t, p.CheckFilter(f), text)
	}

	denied := []string{
		`{"filter": {}}`,
		`{"must": [{"key": "a", "script": "x"}]}`,
		`{"must": [{"key": "a", "match": {"regex": ".*"}}]}`,
		`{"must": [{"key": "a", "range": {"gt": {"x": 1}}}]}`,
		`{"must": [{"has_id": [-1]}]}`,
		`{"must": [{"has_id": ["not-a-uuid"]}]}`,
		`{"must": [{"nested": {"key": "p", "filter": {"must": [{"evil": 1}]}}}]}`,
		`{"must": [{"key": "loc", "geo_radius": {"center": {"lat": 1, "lon": 2, "x": 3}, "radius": 1}}]}`,
		`{"min_should": {"conditions": [], "extra": 1}}`,
		`{"must": ["a"]}`,
	}
	for _, text := range denied {
		f, err := ParseQdrantObject(text)
		require.NoError(t, err, text)
		assert.True(t, IsDenied(p.CheckFilter(f)), text)
	}

	_, err := ParseQdrantObject(`{"a": 1} {"b": 2}`)
	assert.True(t, IsDenied(err), "trailing data")
	_, err = ParseQdrantObject(`[1]`)
	assert.True(t, IsDenied(err))
}

func TestQdrant_WriteFilterNeedsACondition(t *testing.T) {
	p := qdrantPolicy()
	for _, text := range []string{`{}`, `{"must": []}`, `{"min_should": {"conditions": [], "min_count": 0}}`} {
		f, _ := ParseQdrantObject(text)
		assert.True(t, IsDenied(p.CheckWriteFilter(f)), text)
	}
	assert.True(t, IsDenied(p.CheckWriteFilter(nil)))
	f, _ := ParseQdrantObject(`{"must": [{"has_id": [7]}]}`)
	assert.NoError(t, p.CheckWriteFilter(f))
}

func TestQdrant_PointID(t *testing.T) {
	for _, ok := range []any{json.Number("0"), json.Number("18446744073709551615"), "42", "5c56c793-69f3-4fbf-87e6-c4bf54c28c26"} {
		_, err := QdrantPointID(ok)
		assert.NoError(t, err, ok)
	}
	for _, bad := range []any{json.Number("-1"), json.Number("1.5"), json.Number("1e3"), json.Number("18446744073709551616"), "abc", "", nil, true} {
		_, err := QdrantPointID(bad)
		assert.True(t, IsDenied(err), bad)
	}
}

func TestQdrant_Points(t *testing.T) {
	p := qdrantPolicy()
	pts, err := ParseQdrantArray(`[
		{"id": 1, "vector": [0.1, 0.2], "payload": {"name": "a"}},
		{"id": "5c56c793-69f3-4fbf-87e6-c4bf54c28c26", "vector": {"text": [1, 2], "sparse": {"indices": [1, 5], "values": [0.5, 0.2]}}}
	]`)
	require.NoError(t, err)
	assert.NoError(t, p.CheckPoints(pts, 2))
	assert.True(t, IsDenied(p.CheckPoints(pts, 1)), "more points than the cap")

	for _, text := range []string{
		`[]`,
		`[{"vector": [1]}]`,
		`[{"id": 1}]`,
		`[{"id": 1, "vector": []}]`,
		`[{"id": 1, "vector": ["a"]}]`,
		`[{"id": 1, "vector": [1], "payload": [1]}]`,
		`[{"id": 1, "vector": [1], "shard_key": "x"}]`,
		`[{"id": 1, "vector": {"sparse": {"indices": [1], "values": [1, 2]}}}]`,
	} {
		pts, err := ParseQdrantArray(text)
		require.NoError(t, err, text)
		assert.True(t, IsDenied(p.CheckPoints(pts, 10)), text)
	}
}

func TestQdrant_Payload(t *testing.T) {
	p := qdrantPolicy()
	assert.True(t, IsDenied(p.CheckPayload(nil)))
	pl, _ := ParseQdrantObject(`{"status": "done"}`)
	assert.NoError(t, p.CheckPayload(pl))
	assert.True(t, IsDenied(p.CheckPayloadFields([]string{""})))
}
