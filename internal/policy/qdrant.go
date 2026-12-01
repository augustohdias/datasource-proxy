package policy

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

// Qdrant filters are declarative JSON, without code. Still, every key is on an allow list: a key the
// policy does not know is denied, even if Qdrant would accept it.

// qdrantClauses are the boolean parts of a filter.
var qdrantClauses = set("must", "should", "must_not", "min_should")

// qdrantConditions are the keys a single condition may hold. A condition with a boolean clause is a
// nested filter instead.
var qdrantConditions = set(
	"key", "match", "range", "datetime_range", "geo_bounding_box", "geo_radius", "geo_polygon", "values_count",
	"is_empty", "is_null", "has_id", "has_vector", "nested",
)

var qdrantMatch = set("value", "text", "any", "except", "phrase", "text_any")

var qdrantRange = set("gt", "gte", "lt", "lte")

var qdrantGeo = set("top_left", "bottom_right", "lat", "lon", "center", "radius", "exterior", "interiors", "points")

// qdrantPointKeys are the keys of a point to upsert.
var qdrantPointKeys = set("id", "vector", "payload")

var qdrantCollectionName = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,254}$`)

// ParseQdrantObject reads one JSON object, keeping numbers exact (point ids are unsigned 64-bit). An
// empty text is no object.
func ParseQdrantObject(text string) (map[string]any, error) {
	if strings.TrimSpace(text) == "" {
		return nil, nil
	}
	var m map[string]any
	if err := decodeExact(text, &m); err != nil || m == nil {
		return nil, deny("invalid JSON object")
	}
	return m, nil
}

// ParseQdrantArray reads one JSON array.
func ParseQdrantArray(text string) ([]any, error) {
	var a []any
	if err := decodeExact(text, &a); err != nil || a == nil {
		return nil, deny("invalid JSON array")
	}
	return a, nil
}

func decodeExact(text string, out any) error {
	dec := json.NewDecoder(bytes.NewReader([]byte(text)))
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if dec.More() {
		return deny("trailing data after the JSON value")
	}
	return nil
}

// QdrantPointID checks a point id: an unsigned integer or a UUID.
func QdrantPointID(v any) (any, error) {
	switch x := v.(type) {
	case json.Number:
		if isDigits(string(x)) {
			return x, nil
		}
	case string:
		if isDigits(x) {
			return json.Number(x), nil
		}
		if _, err := uuid.Parse(x); err == nil {
			return x, nil
		}
	}
	return nil, deny("a point id is an unsigned integer or a UUID")
}

// isDigits accepts an unsigned 64-bit integer written in plain digits.
func isDigits(s string) bool {
	if s == "" || strings.HasPrefix(s, "+") {
		return false
	}
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}

// QdrantPolicy checks Qdrant requests against the scope of one source.
type QdrantPolicy struct{ scope Scope }

func NewQdrantPolicy(scope Scope) QdrantPolicy { return QdrantPolicy{scope: scope} }

// CheckCollection allows a collection in scope with a plain name: it goes in the request path.
func (p QdrantPolicy) CheckCollection(name string) error {
	switch {
	case !qdrantCollectionName.MatchString(name) || strings.Contains(name, ".."):
		return deny("invalid collection name %q", name)
	case !p.scope.Allows(name):
		return deny("collection %s is outside the environment scope", name)
	}
	return nil
}

// CheckFilter checks a filter; nil is no filter.
func (p QdrantPolicy) CheckFilter(f map[string]any) error {
	if f == nil {
		return nil
	}
	return qdrantFilter(f)
}

// CheckWriteFilter checks the filter of a payload change or delete: it must hold a condition, like
// UPDATE and DELETE without WHERE.
func (p QdrantPolicy) CheckWriteFilter(f map[string]any) error {
	if !hasCondition(f) {
		return deny("a payload change or delete needs a filter with at least one condition")
	}
	return qdrantFilter(f)
}

func hasCondition(f map[string]any) bool {
	for _, clause := range []string{"must", "should", "must_not"} {
		switch x := f[clause].(type) {
		case []any:
			if len(x) > 0 {
				return true
			}
		case map[string]any:
			return true
		}
	}
	if ms, ok := f["min_should"].(map[string]any); ok {
		if cs, ok := ms["conditions"].([]any); ok && len(cs) > 0 {
			return true
		}
	}
	return false
}

func qdrantFilter(f map[string]any) error {
	for k, v := range f {
		if !qdrantClauses[k] {
			return deny("filter clause %s is not allowed", k)
		}
		if k == "min_should" {
			ms, ok := v.(map[string]any)
			if !ok {
				return deny("min_should needs an object")
			}
			for mk, mv := range ms {
				switch mk {
				case "conditions":
					if err := qdrantConditionList(mv); err != nil {
						return err
					}
				case "min_count":
					if _, ok := mv.(json.Number); !ok {
						return deny("min_count must be a number")
					}
				default:
					return deny("min_should option %s is not allowed", mk)
				}
			}
			continue
		}
		if err := qdrantConditionList(v); err != nil {
			return err
		}
	}
	return nil
}

func qdrantConditionList(v any) error {
	switch x := v.(type) {
	case nil:
		return nil
	case map[string]any:
		return qdrantCondition(x)
	case []any:
		for _, c := range x {
			m, ok := c.(map[string]any)
			if !ok {
				return deny("a condition must be an object")
			}
			if err := qdrantCondition(m); err != nil {
				return err
			}
		}
		return nil
	}
	return deny("conditions must be an object or an array")
}

func qdrantCondition(c map[string]any) error {
	for k := range c {
		if qdrantClauses[k] {
			return qdrantFilter(c)
		}
	}
	for k, v := range c {
		if !qdrantConditions[k] {
			return deny("filter condition %s is not allowed", k)
		}
		var err error
		switch k {
		case "key":
			err = stringValue("key", v)
		case "match":
			err = qdrantKeys("match", v, qdrantMatch)
		case "range", "datetime_range", "values_count":
			err = qdrantKeys(k, v, qdrantRange)
		case "geo_bounding_box", "geo_radius", "geo_polygon":
			err = qdrantGeoValue(v)
		case "is_empty", "is_null":
			err = qdrantKeys(k, v, set("key"))
		case "has_id":
			ids, ok := v.([]any)
			if !ok {
				return deny("has_id needs an array of point ids")
			}
			for _, id := range ids {
				if _, err := QdrantPointID(id); err != nil {
					return err
				}
			}
		case "has_vector":
			err = stringValue("has_vector", v)
		case "nested":
			n, ok := v.(map[string]any)
			if !ok {
				return deny("nested needs an object")
			}
			for nk, nv := range n {
				switch nk {
				case "key":
					err = stringValue("nested key", nv)
				case "filter":
					f, ok := nv.(map[string]any)
					if !ok {
						return deny("nested filter needs an object")
					}
					err = qdrantFilter(f)
				default:
					err = deny("nested option %s is not allowed", nk)
				}
				if err != nil {
					return err
				}
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func qdrantKeys(name string, v any, allowed map[string]bool) error {
	m, ok := v.(map[string]any)
	if !ok {
		return deny("%s needs an object", name)
	}
	for k, x := range m {
		if !allowed[k] {
			return deny("%s option %s is not allowed", name, k)
		}
		if _, nested := x.(map[string]any); nested {
			return deny("%s option %s takes a value, not an object", name, k)
		}
	}
	return nil
}

func qdrantGeoValue(v any) error {
	switch x := v.(type) {
	case json.Number:
		return nil
	case []any:
		for _, item := range x {
			if err := qdrantGeoValue(item); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		for k, item := range x {
			if !qdrantGeo[k] {
				return deny("geo option %s is not allowed", k)
			}
			if err := qdrantGeoValue(item); err != nil {
				return err
			}
		}
		return nil
	}
	return deny("geo conditions take numbers and objects of coordinates")
}

// CheckPayloadFields checks the payload fields a read returns: plain field paths.
func (p QdrantPolicy) CheckPayloadFields(fields []string) error {
	for _, f := range fields {
		if f == "" || len(f) > 255 {
			return deny("invalid payload field %q", f)
		}
	}
	return nil
}

// CheckPayload checks the payload to set: a non-empty object.
func (p QdrantPolicy) CheckPayload(payload map[string]any) error {
	if len(payload) == 0 {
		return deny("the payload to set is empty")
	}
	return nil
}

// CheckPoints checks the points of an upsert: at most max, each with an id, a vector and an optional
// payload. An upsert replaces a point with the same id.
func (p QdrantPolicy) CheckPoints(points []any, max int) error {
	if len(points) == 0 {
		return deny("nothing to upsert")
	}
	if len(points) > max {
		return deny("%d points is above the environment cap of %d", len(points), max)
	}
	for i, item := range points {
		pt, ok := item.(map[string]any)
		if !ok {
			return deny("point %d is not an object", i)
		}
		for k := range pt {
			if !qdrantPointKeys[k] {
				return deny("point %d: key %s is not allowed (id, vector, payload)", i, k)
			}
		}
		id, err := QdrantPointID(pt["id"])
		if err != nil {
			return deny("point %d: %v", i, err)
		}
		pt["id"] = id
		if err := qdrantVector(pt["vector"]); err != nil {
			return deny("point %d: %v", i, err)
		}
		if payload, ok := pt["payload"]; ok {
			if _, ok := payload.(map[string]any); !ok && payload != nil {
				return deny("point %d: payload must be an object", i)
			}
		}
	}
	return nil
}

// qdrantVector accepts a dense vector, a sparse one, or an object of named vectors.
func qdrantVector(v any) error {
	switch x := v.(type) {
	case []any:
		if len(x) == 0 {
			return deny("empty vector")
		}
		return numbers(x)
	case map[string]any:
		if idx, ok := x["indices"]; ok {
			if len(x) != 2 {
				return deny("a sparse vector has indices and values only")
			}
			ia, ok1 := idx.([]any)
			va, ok2 := x["values"].([]any)
			if !ok1 || !ok2 || len(ia) != len(va) {
				return deny("a sparse vector needs indices and values of the same length")
			}
			if err := numbers(ia); err != nil {
				return err
			}
			return numbers(va)
		}
		if len(x) == 0 {
			return deny("no vector")
		}
		for name, nv := range x {
			if name == "" {
				return deny("empty vector name")
			}
			if err := qdrantVector(nv); err != nil {
				return err
			}
		}
		return nil
	}
	return deny("a point needs a vector")
}

func numbers(a []any) error {
	for _, n := range a {
		if _, ok := n.(json.Number); !ok {
			return deny("vectors hold numbers only")
		}
	}
	return nil
}

// Payload returns the with_payload value of a read: no payload, the asked fields (none protected),
// or everything except the protected fields.
func (p QdrantPolicy) Payload(coll string, fields []string, none bool) (any, error) {
	if none {
		return false, nil
	}
	if len(fields) > 0 {
		for _, f := range fields {
			if hit, ok := p.scope.Protected.Conflicts(coll, f); ok {
				return nil, deny("payload field %s.%s is protected", coll, hit)
			}
		}
		return fields, nil
	}
	if protected := p.scope.Protected.Fields(coll); len(protected) > 0 {
		return map[string]any{"exclude": protected}, nil
	}
	return true, nil
}

// CheckFilterReferences denies a filter on a protected payload field: Qdrant filters the stored
// payload, so the answer would tell whether a guess about the value is right.
func (p QdrantPolicy) CheckFilterReferences(coll string, f map[string]any) error {
	if len(p.scope.Protected.Fields(coll)) == 0 || f == nil {
		return nil
	}
	return p.filterKeys(coll, "", f)
}

func (p QdrantPolicy) filterKeys(coll, prefix string, v any) error {
	switch x := v.(type) {
	case map[string]any:
		if key, ok := x["key"].(string); ok {
			if hit, conflict := p.scope.Protected.Conflicts(coll, joinPath(prefix, key)); conflict {
				return deny("payload field %s.%s is protected", coll, hit)
			}
		}
		for k, item := range x {
			next := prefix
			if k == "nested" {
				if n, ok := item.(map[string]any); ok {
					key, _ := n["key"].(string)
					if hit, conflict := p.scope.Protected.Conflicts(coll, joinPath(prefix, key)); conflict {
						return deny("payload field %s.%s is protected", coll, hit)
					}
					next = joinPath(prefix, key)
					if err := p.filterKeys(coll, next, n["filter"]); err != nil {
						return err
					}
					continue
				}
			}
			if err := p.filterKeys(coll, next, item); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range x {
			if err := p.filterKeys(coll, prefix, item); err != nil {
				return err
			}
		}
	}
	return nil
}

// CheckPayloadReferences denies setting a protected payload field.
func (p QdrantPolicy) CheckPayloadReferences(coll string, payload map[string]any) error {
	for k := range payload {
		if hit, ok := p.scope.Protected.Conflicts(coll, k); ok {
			return deny("payload field %s.%s is protected", coll, hit)
		}
	}
	return nil
}
