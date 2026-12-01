package policy

import (
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// MongoDB requests arrive as Extended JSON and are checked as a tree. Every operator is on an allow
// list: an operator the policy does not know is denied, even if MongoDB would accept it.

// queryOperators may appear in a filter ($match, find, count, update and delete filters).
var queryOperators = set(
	"$eq", "$ne", "$gt", "$gte", "$lt", "$lte", "$in", "$nin",
	"$and", "$or", "$nor", "$not", "$exists", "$type", "$regex", "$options",
	"$elemMatch", "$size", "$all", "$mod", "$expr", "$comment",
	"$text", "$search", "$language", "$caseSensitive", "$diacriticSensitive",
	"$geoWithin", "$geoIntersects", "$near", "$nearSphere", "$geometry", "$box", "$center", "$centerSphere",
	"$polygon", "$maxDistance", "$minDistance",
	"$bitsAllSet", "$bitsAnySet", "$bitsAllClear", "$bitsAnyClear",
)

// expressionOperators are the pure aggregation expressions and accumulators. $function and
// $accumulator, which run JavaScript, are left out on purpose.
var expressionOperators = set(
	// arithmetic
	"$abs", "$add", "$ceil", "$divide", "$exp", "$floor", "$ln", "$log", "$log10", "$mod", "$multiply",
	"$pow", "$round", "$sqrt", "$subtract", "$trunc",
	// array
	"$arrayElemAt", "$arrayToObject", "$concatArrays", "$filter", "$first", "$firstN", "$in", "$indexOfArray",
	"$isArray", "$last", "$lastN", "$map", "$maxN", "$minN", "$objectToArray", "$range", "$reduce",
	"$reverseArray", "$size", "$slice", "$sortArray", "$zip",
	// boolean and comparison
	"$and", "$not", "$or", "$cmp", "$eq", "$gt", "$gte", "$lt", "$lte", "$ne",
	// conditional
	"$cond", "$ifNull", "$switch",
	// date
	"$dateAdd", "$dateDiff", "$dateFromParts", "$dateFromString", "$dateSubtract", "$dateToParts",
	"$dateToString", "$dateTrunc", "$dayOfMonth", "$dayOfWeek", "$dayOfYear", "$hour", "$isoDayOfWeek",
	"$isoWeek", "$isoWeekYear", "$millisecond", "$minute", "$month", "$second", "$toDate", "$week", "$year",
	// object, set and misc
	"$literal", "$getField", "$setField", "$unsetField", "$mergeObjects", "$let", "$rand", "$sampleRate",
	"$allElementsTrue", "$anyElementTrue", "$setDifference", "$setEquals", "$setIntersection", "$setIsSubset",
	"$setUnion", "$binarySize", "$bsonSize", "$meta", "$tsSecond", "$tsIncrement",
	"$bitAnd", "$bitOr", "$bitXor", "$bitNot",
	// string
	"$concat", "$indexOfBytes", "$indexOfCP", "$ltrim", "$regexFind", "$regexFindAll", "$regexMatch",
	"$replaceOne", "$replaceAll", "$rtrim", "$split", "$strLenBytes", "$strLenCP", "$strcasecmp", "$substr",
	"$substrBytes", "$substrCP", "$toLower", "$toString", "$trim", "$toUpper",
	// type
	"$convert", "$isNumber", "$toBool", "$toDecimal", "$toDouble", "$toInt", "$toLong", "$toObjectId",
	"$type", "$toUUID",
	// trigonometry
	"$sin", "$cos", "$tan", "$asin", "$acos", "$atan", "$atan2", "$asinh", "$acosh", "$atanh", "$sinh",
	"$cosh", "$tanh", "$degreesToRadians", "$radiansToDegrees",
	// accumulators and window functions
	"$avg", "$max", "$min", "$sum", "$stdDevPop", "$stdDevSamp", "$push", "$addToSet", "$count", "$median",
	"$percentile", "$top", "$topN", "$bottom", "$bottomN", "$mergeObjects",
	"$derivative", "$integral", "$covariancePop", "$covarianceSamp", "$expMovingAvg", "$shift", "$rank",
	"$denseRank", "$documentNumber", "$locf", "$linearFill",
	// projection only
	"$elemMatch",
)

// stages are the read-only aggregation stages. $out, $merge and the server introspection stages
// ($currentOp, $collStats, $indexStats, $listSessions, ...) are left out on purpose.
var stages = set(
	"$match", "$project", "$addFields", "$set", "$unset", "$group", "$sort", "$limit", "$skip", "$count",
	"$unwind", "$lookup", "$graphLookup", "$unionWith", "$facet", "$bucket", "$bucketAuto", "$sortByCount",
	"$replaceRoot", "$replaceWith", "$sample", "$redact", "$geoNear", "$densify", "$fill", "$setWindowFields",
)

// updateOperators are the field update operators. Pipeline updates and replacement documents are
// denied, and so is upsert.
var updateOperators = set(
	"$set", "$unset", "$inc", "$mul", "$min", "$max", "$rename", "$currentDate",
	"$push", "$addToSet", "$pull", "$pullAll", "$pop",
)

// pushModifiers may appear inside a $push or $addToSet value.
var pushModifiers = set("$each", "$position", "$slice", "$sort")

func set(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, i := range items {
		m[i] = true
	}
	return m
}

// ParseMongoDocument reads one Extended JSON object. An empty text is an empty document.
func ParseMongoDocument(text string) (bson.D, error) {
	if strings.TrimSpace(text) == "" {
		return bson.D{}, nil
	}
	var d bson.D
	if err := bson.UnmarshalExtJSON([]byte(text), false, &d); err != nil {
		return nil, deny("invalid Extended JSON object: %v", err)
	}
	return d, nil
}

// ParseMongoArray reads one Extended JSON array (a pipeline or a list of documents).
func ParseMongoArray(text string) (bson.A, error) {
	var wrapper struct {
		A bson.A `bson:"a"`
	}
	if err := bson.UnmarshalExtJSON([]byte(`{"a":`+text+`}`), false, &wrapper); err != nil {
		return nil, deny("invalid Extended JSON array: %v", err)
	}
	if wrapper.A == nil {
		return nil, deny("expected a JSON array")
	}
	return wrapper.A, nil
}

// MongoPolicy checks MongoDB requests against the scope of one source.
type MongoPolicy struct{ scope Scope }

func NewMongoPolicy(scope Scope) MongoPolicy { return MongoPolicy{scope: scope} }

// CheckCollection allows a collection in scope. System collections are never exposed, not even by
// the wildcard.
func (p MongoPolicy) CheckCollection(name string) error {
	switch {
	case name == "" || len(name) > 255:
		return deny("invalid collection name")
	case strings.ContainsAny(name, "$\x00"):
		return deny("invalid collection name %q", name)
	case strings.HasPrefix(strings.ToLower(name), "system."):
		return deny("system collections are never exposed")
	case !p.scope.Allows(name):
		return deny("collection %s is outside the environment scope", name)
	}
	return nil
}

// CheckFilter checks a query filter.
func (p MongoPolicy) CheckFilter(filter bson.D) error { return p.query(filter) }

// CheckWriteFilter checks the filter of an update or delete: an empty filter would touch the whole
// collection and is denied, like UPDATE and DELETE without WHERE.
func (p MongoPolicy) CheckWriteFilter(filter bson.D) error {
	if len(filter) == 0 {
		return deny("an update or delete needs a non-empty filter")
	}
	return p.query(filter)
}

// CheckProjection checks a find projection or sort.
func (p MongoPolicy) CheckProjection(projection bson.D) error { return p.expr(projection) }

func (p MongoPolicy) query(v any) error {
	switch x := v.(type) {
	case bson.D:
		for _, e := range x {
			if strings.HasPrefix(e.Key, "$") {
				if !queryOperators[e.Key] {
					return deny("query operator %s is not allowed", e.Key)
				}
				if e.Key == "$expr" {
					if err := p.expr(e.Value); err != nil {
						return err
					}
					continue
				}
			}
			if err := p.query(e.Value); err != nil {
				return err
			}
		}
	case bson.A:
		for _, item := range x {
			if err := p.query(item); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p MongoPolicy) expr(v any) error {
	switch x := v.(type) {
	case bson.D:
		for _, e := range x {
			if strings.HasPrefix(e.Key, "$") && !expressionOperators[e.Key] {
				return deny("expression operator %s is not allowed", e.Key)
			}
			check := p.expr
			if e.Key == "$elemMatch" {
				check = p.query
			}
			if err := check(e.Value); err != nil {
				return err
			}
		}
	case bson.A:
		for _, item := range x {
			if err := p.expr(item); err != nil {
				return err
			}
		}
	}
	return nil
}

// CheckPipeline checks an aggregation pipeline, recursing into $lookup, $unionWith, $graphLookup and
// $facet, whose collections must also be in scope.
func (p MongoPolicy) CheckPipeline(pipeline bson.A) error {
	for i, item := range pipeline {
		stage, ok := item.(bson.D)
		if !ok || len(stage) != 1 {
			return deny("pipeline stage %d must be an object with exactly one stage", i)
		}
		name, body := stage[0].Key, stage[0].Value
		if !stages[name] {
			return deny("aggregation stage %s is not allowed", name)
		}
		if err := p.stage(name, body); err != nil {
			return err
		}
	}
	return nil
}

func (p MongoPolicy) stage(name string, body any) error {
	switch name {
	case "$match":
		return p.query(body)
	case "$lookup":
		spec, ok := body.(bson.D)
		if !ok {
			return deny("$lookup needs an object")
		}
		for _, e := range spec {
			var err error
			switch e.Key {
			case "from":
				err = p.collectionValue(e.Value)
			case "pipeline":
				err = p.subPipeline(e.Value)
			case "let":
				err = p.expr(e.Value)
			case "localField", "foreignField", "as":
				err = stringValue(e.Key, e.Value)
			default:
				err = deny("$lookup option %s is not allowed", e.Key)
			}
			if err != nil {
				return err
			}
		}
		return nil
	case "$graphLookup":
		spec, ok := body.(bson.D)
		if !ok {
			return deny("$graphLookup needs an object")
		}
		for _, e := range spec {
			var err error
			switch e.Key {
			case "from":
				err = p.collectionValue(e.Value)
			case "restrictSearchWithMatch":
				err = p.query(e.Value)
			case "startWith":
				err = p.expr(e.Value)
			case "connectFromField", "connectToField", "as", "maxDepth", "depthField":
				err = p.expr(e.Value)
			default:
				err = deny("$graphLookup option %s is not allowed", e.Key)
			}
			if err != nil {
				return err
			}
		}
		return nil
	case "$unionWith":
		if coll, ok := body.(string); ok {
			return p.CheckCollection(coll)
		}
		spec, ok := body.(bson.D)
		if !ok {
			return deny("$unionWith needs a collection name or an object")
		}
		for _, e := range spec {
			var err error
			switch e.Key {
			case "coll":
				err = p.collectionValue(e.Value)
			case "pipeline":
				err = p.subPipeline(e.Value)
			default:
				err = deny("$unionWith option %s is not allowed", e.Key)
			}
			if err != nil {
				return err
			}
		}
		return nil
	case "$facet":
		spec, ok := body.(bson.D)
		if !ok {
			return deny("$facet needs an object")
		}
		for _, e := range spec {
			if err := p.subPipeline(e.Value); err != nil {
				return err
			}
		}
		return nil
	case "$geoNear":
		spec, ok := body.(bson.D)
		if !ok {
			return deny("$geoNear needs an object")
		}
		for _, e := range spec {
			check := p.expr
			if e.Key == "query" {
				check = p.query
			}
			if err := check(e.Value); err != nil {
				return err
			}
		}
		return nil
	default:
		return p.expr(body)
	}
}

func (p MongoPolicy) collectionValue(v any) error {
	name, ok := v.(string)
	if !ok {
		return deny("a collection must be named by a string in the source's database")
	}
	return p.CheckCollection(name)
}

func (p MongoPolicy) subPipeline(v any) error {
	pipeline, ok := v.(bson.A)
	if !ok {
		return deny("a sub-pipeline must be an array")
	}
	return p.CheckPipeline(pipeline)
}

func stringValue(key string, v any) error {
	if _, ok := v.(string); !ok {
		return deny("%s must be a string", key)
	}
	return nil
}

// CheckUpdate checks an update document: only field update operators, no pipeline, no replacement.
func (p MongoPolicy) CheckUpdate(update bson.D) error {
	if len(update) == 0 {
		return deny("the update is empty")
	}
	for _, op := range update {
		if !updateOperators[op.Key] {
			return deny("update operator %s is not allowed (use $set, $unset, $inc, ...; replacements and pipelines are denied)", op.Key)
		}
		fields, ok := op.Value.(bson.D)
		if !ok || len(fields) == 0 {
			return deny("%s needs an object of fields", op.Key)
		}
		for _, f := range fields {
			if f.Key == "" || strings.HasPrefix(f.Key, "$") {
				return deny("invalid field %q in %s", f.Key, op.Key)
			}
			var err error
			switch op.Key {
			case "$pull":
				err = p.query(f.Value)
			case "$push", "$addToSet":
				err = pushValue(f.Value)
			case "$currentDate":
				err = currentDateValue(f.Value)
			case "$rename":
				err = stringValue("$rename target", f.Value)
			default:
				err = literal(f.Value)
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func pushValue(v any) error {
	d, ok := v.(bson.D)
	if !ok || len(d) == 0 || !strings.HasPrefix(d[0].Key, "$") {
		return literal(v)
	}
	for _, e := range d {
		if !pushModifiers[e.Key] {
			return deny("push modifier %s is not allowed", e.Key)
		}
		if err := literal(e.Value); err != nil {
			return err
		}
	}
	return nil
}

func currentDateValue(v any) error {
	if _, ok := v.(bool); ok {
		return nil
	}
	if d, ok := v.(bson.D); ok && len(d) == 1 && d[0].Key == "$type" && (d[0].Value == "date" || d[0].Value == "timestamp") {
		return nil
	}
	return deny(`$currentDate takes true or {"$type": "date" | "timestamp"}`)
}

// literal denies any $-prefixed key: a value written as data must not carry operators.
func literal(v any) error {
	switch x := v.(type) {
	case bson.D:
		for _, e := range x {
			if strings.HasPrefix(e.Key, "$") {
				return deny("field names starting with $ are not allowed in written values (%s)", e.Key)
			}
			if err := literal(e.Value); err != nil {
				return err
			}
		}
	case bson.A:
		for _, item := range x {
			if err := literal(item); err != nil {
				return err
			}
		}
	}
	return nil
}

// CheckDocuments checks the documents of an insert: objects with no $-prefixed key, at most max.
func (p MongoPolicy) CheckDocuments(docs bson.A, max int) error {
	if len(docs) == 0 {
		return deny("nothing to insert")
	}
	if len(docs) > max {
		return deny("%d documents is above the environment cap of %d", len(docs), max)
	}
	for i, d := range docs {
		if _, ok := d.(bson.D); !ok {
			return deny("document %d is not an object", i)
		}
		if err := literal(d); err != nil {
			return err
		}
	}
	return nil
}

// unsetStage hides the protected fields of a collection; nil when it protects nothing.
func (p MongoPolicy) unsetStage(coll string) bson.D {
	fields := p.scope.Protected.Fields(coll)
	if len(fields) == 0 {
		return nil
	}
	list := bson.A{}
	for _, f := range fields {
		list = append(list, f)
	}
	return bson.D{{Key: "$unset", Value: list}}
}

// Hide rewrites a checked pipeline so no stage sees a protected field: an $unset goes first, and first
// in the sub-pipeline of every $lookup and $unionWith that reads a collection with protected fields.
// What cannot be rewritten that way is denied: $graphLookup and $geoNear on such a collection, and a
// $lookup that joins on a protected field.
func (p MongoPolicy) Hide(coll string, pipeline bson.A) (bson.A, error) {
	if p.scope.Protected.Empty() {
		return pipeline, nil
	}
	out := bson.A{}
	if unset := p.unsetStage(coll); unset != nil {
		if len(pipeline) > 0 {
			if first, ok := pipeline[0].(bson.D); ok && len(first) == 1 && first[0].Key == "$geoNear" {
				return nil, deny("$geoNear is not allowed on %s, which has protected fields", coll)
			}
		}
		out = append(out, unset)
	}
	for _, item := range pipeline {
		stage := item.(bson.D)
		name, body := stage[0].Key, stage[0].Value
		var err error
		switch name {
		case "$lookup":
			body, err = p.hideLookup(body.(bson.D))
		case "$unionWith":
			body, err = p.hideUnionWith(body)
		case "$graphLookup":
			from, _ := lookupValue(body.(bson.D), "from").(string)
			if len(p.scope.Protected.Fields(from)) > 0 {
				err = deny("$graphLookup is not allowed on %s, which has protected fields", from)
			}
		case "$facet":
			facets := bson.D{}
			for _, f := range body.(bson.D) {
				sub, ferr := p.hideSub(f.Value.(bson.A))
				if ferr != nil {
					return nil, ferr
				}
				facets = append(facets, bson.E{Key: f.Key, Value: sub})
			}
			body = facets
		}
		if err != nil {
			return nil, err
		}
		out = append(out, bson.D{{Key: name, Value: body}})
	}
	return out, nil
}

// hideSub rewrites a sub-pipeline that runs on documents already hidden (a $facet).
func (p MongoPolicy) hideSub(pipeline bson.A) (bson.A, error) {
	hidden, err := p.Hide("", pipeline)
	return hidden, err
}

func lookupValue(d bson.D, key string) any {
	for _, e := range d {
		if e.Key == key {
			return e.Value
		}
	}
	return nil
}

func (p MongoPolicy) hideLookup(spec bson.D) (bson.D, error) {
	from, _ := lookupValue(spec, "from").(string)
	if ff, ok := lookupValue(spec, "foreignField").(string); ok {
		if f, hit := p.scope.Protected.Conflicts(from, ff); hit {
			return nil, deny("$lookup cannot join on %s.%s, a protected field", from, f)
		}
	}
	sub, _ := lookupValue(spec, "pipeline").(bson.A)
	hidden, err := p.Hide(from, sub)
	if err != nil {
		return nil, err
	}
	out := bson.D{}
	for _, e := range spec {
		if e.Key != "pipeline" {
			out = append(out, e)
		}
	}
	if len(hidden) > 0 {
		out = append(out, bson.E{Key: "pipeline", Value: hidden})
	}
	return out, nil
}

func (p MongoPolicy) hideUnionWith(body any) (any, error) {
	if coll, ok := body.(string); ok {
		body = bson.D{{Key: "coll", Value: coll}}
	}
	spec := body.(bson.D)
	coll, _ := lookupValue(spec, "coll").(string)
	sub, _ := lookupValue(spec, "pipeline").(bson.A)
	hidden, err := p.Hide(coll, sub)
	if err != nil {
		return nil, err
	}
	out := bson.D{{Key: "coll", Value: coll}}
	if len(hidden) > 0 {
		out = append(out, bson.E{Key: "pipeline", Value: hidden})
	}
	return out, nil
}

// CheckWriteReferences denies a write filter or update that names a protected field: the count of
// changed documents would tell whether a guess about the value is right.
func (p MongoPolicy) CheckWriteReferences(coll string, docs ...bson.D) error {
	if len(p.scope.Protected.Fields(coll)) == 0 {
		return nil
	}
	for _, d := range docs {
		if err := p.references(coll, "", d); err != nil {
			return err
		}
	}
	return nil
}

func (p MongoPolicy) references(coll, prefix string, v any) error {
	switch x := v.(type) {
	case bson.D:
		for _, e := range x {
			path := prefix
			if !strings.HasPrefix(e.Key, "$") {
				path = joinPath(prefix, e.Key)
				if f, hit := p.scope.Protected.Conflicts(coll, path); hit {
					return deny("field %s.%s is protected", coll, f)
				}
			}
			if err := p.references(coll, path, e.Value); err != nil {
				return err
			}
		}
	case bson.A:
		for _, item := range x {
			if err := p.references(coll, prefix, item); err != nil {
				return err
			}
		}
	case string:
		// "$field" in an expression; "$$ROOT" and "$$CURRENT" hold the whole document.
		lower := strings.ToLower(x)
		if strings.HasPrefix(lower, "$$root") || strings.HasPrefix(lower, "$$current") {
			return deny("%s is not allowed on %s, which has protected fields", x, coll)
		}
		if strings.HasPrefix(x, "$") && !strings.HasPrefix(x, "$$") {
			if f, hit := p.scope.Protected.Conflicts(coll, x[1:]); hit {
				return deny("field %s.%s is protected", coll, f)
			}
		}
	}
	return nil
}

func joinPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

// Protects reports whether the collection has protected fields.
func (p MongoPolicy) Protects(coll string) bool { return len(p.scope.Protected.Fields(coll)) > 0 }
