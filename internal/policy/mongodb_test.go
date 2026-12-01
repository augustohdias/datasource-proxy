package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mongoPolicy() MongoPolicy {
	return NewMongoPolicy(NewScope("appdb", []string{"creators", "campaigns"}))
}

func TestMongo_CheckCollection(t *testing.T) {
	p := mongoPolicy()
	assert.NoError(t, p.CheckCollection("Creators"))
	assert.True(t, IsDenied(p.CheckCollection("invoices")))
	assert.True(t, IsDenied(p.CheckCollection("")))
	assert.True(t, IsDenied(p.CheckCollection("a$b")))

	wildcard := NewMongoPolicy(NewScope("appdb", []string{"*"}))
	assert.NoError(t, wildcard.CheckCollection("anything"))
	assert.True(t, IsDenied(wildcard.CheckCollection("system.users")), "the wildcard never exposes system collections")
}

func TestMongo_Filter(t *testing.T) {
	p := mongoPolicy()
	allowed := []string{
		``,
		`{}`,
		`{"status": "active", "followers": {"$gte": 1000}}`,
		`{"_id": {"$oid": "65a1b2c3d4e5f60718293a4b"}}`,
		`{"createdAt": {"$gte": {"$date": "2026-01-01T00:00:00Z"}}}`,
		`{"$or": [{"a": 1}, {"b": {"$in": [1, 2]}}], "tags": {"$elemMatch": {"$eq": "x"}}}`,
		`{"name": {"$regex": "^ana", "$options": "i"}}`,
		`{"$expr": {"$gt": ["$likes", {"$multiply": ["$views", 0.1]}]}}`,
	}
	for _, text := range allowed {
		d, err := ParseMongoDocument(text)
		require.NoError(t, err, text)
		assert.NoError(t, p.CheckFilter(d), text)
	}

	denied := []string{
		`{"$where": "this.a == 1"}`,
		`{"a": {"$where": "1"}}`,
		`{"$or": [{"$where": "sleep(1000)"}]}`,
		`{"$expr": {"$function": {"body": "function(){return 1}", "args": [], "lang": "js"}}}`,
		`{"$jsonSchema": {}}`,
		`{"a": {"$unknownOp": 1}}`,
	}
	for _, text := range denied {
		d, err := ParseMongoDocument(text)
		require.NoError(t, err, text)
		assert.True(t, IsDenied(p.CheckFilter(d)), text)
	}

	_, err := ParseMongoDocument(`{"a": `)
	assert.True(t, IsDenied(err))
	_, err = ParseMongoDocument(`[1]`)
	assert.True(t, IsDenied(err))
}

func TestMongo_WriteFilterNeedsConditions(t *testing.T) {
	p := mongoPolicy()
	empty, _ := ParseMongoDocument(`{}`)
	assert.True(t, IsDenied(p.CheckWriteFilter(empty)))
	some, _ := ParseMongoDocument(`{"_id": 1}`)
	assert.NoError(t, p.CheckWriteFilter(some))
}

func TestMongo_Projection(t *testing.T) {
	p := mongoPolicy()
	d, _ := ParseMongoDocument(`{"name": 1, "tags": {"$slice": 3}, "posts": {"$elemMatch": {"likes": {"$gt": 5}}}, "upper": {"$toUpper": "$name"}}`)
	assert.NoError(t, p.CheckProjection(d))
	d, _ = ParseMongoDocument(`{"x": {"$function": {"body": "f", "args": [], "lang": "js"}}}`)
	assert.True(t, IsDenied(p.CheckProjection(d)))
}

func TestMongo_Pipeline(t *testing.T) {
	p := mongoPolicy()
	allowed := []string{
		`[]`,
		`[{"$match": {"status": "active"}}, {"$group": {"_id": "$country", "n": {"$sum": 1}}}, {"$sort": {"n": -1}}, {"$limit": 10}]`,
		`[{"$lookup": {"from": "campaigns", "localField": "campaignId", "foreignField": "_id", "as": "c"}}]`,
		`[{"$lookup": {"from": "campaigns", "let": {"id": "$campaignId"}, "pipeline": [{"$match": {"$expr": {"$eq": ["$_id", "$$id"]}}}], "as": "c"}}]`,
		`[{"$unionWith": "campaigns"}, {"$unionWith": {"coll": "campaigns", "pipeline": [{"$project": {"_id": 1}}]}}]`,
		`[{"$facet": {"a": [{"$count": "n"}], "b": [{"$sample": {"size": 3}}]}}]`,
		`[{"$graphLookup": {"from": "creators", "startWith": "$ref", "connectFromField": "ref", "connectToField": "_id", "as": "chain", "maxDepth": 2}}]`,
		`[{"$setWindowFields": {"partitionBy": "$country", "sortBy": {"at": 1}, "output": {"cum": {"$sum": "$n", "window": {"documents": ["unbounded", "current"]}}}}}]`,
	}
	for _, text := range allowed {
		pl, err := ParseMongoArray(text)
		require.NoError(t, err, text)
		assert.NoError(t, p.CheckPipeline(pl), text)
	}

	denied := []string{
		`[{"$out": "copy"}]`,
		`[{"$merge": {"into": "creators"}}]`,
		`[{"$currentOp": {}}]`,
		`[{"$collStats": {}}]`,
		`[{"$documents": [{"a": 1}]}]`,
		`[{"$match": {"$where": "1"}}]`,
		`[{"$group": {"_id": null, "x": {"$accumulator": {}}}}]`,
		`[{"$lookup": {"from": "invoices", "localField": "a", "foreignField": "b", "as": "c"}}]`,
		`[{"$lookup": {"from": {"db": "other", "coll": "creators"}, "localField": "a", "foreignField": "b", "as": "c"}}]`,
		`[{"$lookup": {"from": "campaigns", "pipeline": [{"$out": "x"}], "as": "c"}}]`,
		`[{"$unionWith": "invoices"}]`,
		`[{"$unionWith": {"coll": "campaigns", "pipeline": [{"$lookup": {"from": "invoices", "localField": "a", "foreignField": "b", "as": "c"}}]}}]`,
		`[{"$facet": {"a": [{"$unionWith": "system.users"}]}}]`,
		`[{"$graphLookup": {"from": "invoices", "startWith": "$a", "connectFromField": "a", "connectToField": "b", "as": "c"}}]`,
		`[{"$match": {}, "$limit": 1}]`,
		`["$match"]`,
	}
	for _, text := range denied {
		pl, err := ParseMongoArray(text)
		require.NoError(t, err, text)
		assert.True(t, IsDenied(p.CheckPipeline(pl)), text)
	}

	_, err := ParseMongoArray(`{"$match": {}}`)
	assert.True(t, IsDenied(err), "a pipeline must be an array")
}

func TestMongo_Update(t *testing.T) {
	p := mongoPolicy()
	allowed := []string{
		`{"$set": {"status": "done", "meta.by": "proxy"}, "$inc": {"n": 1}}`,
		`{"$push": {"tags": {"$each": ["a", "b"], "$slice": -10}}}`,
		`{"$pull": {"tags": {"$in": ["a"]}}}`,
		`{"$currentDate": {"updatedAt": true, "seenAt": {"$type": "timestamp"}}}`,
		`{"$rename": {"old": "new"}}`,
		`{"$set": {"items.$.qty": 2}}`,
	}
	for _, text := range allowed {
		d, err := ParseMongoDocument(text)
		require.NoError(t, err, text)
		assert.NoError(t, p.CheckUpdate(d), text)
	}

	denied := []string{
		`{}`,
		`{"status": "done"}`,
		`{"$set": {}}`,
		`{"$setOnInsert": {"a": 1}}`,
		`{"$set": {"$where": 1}}`,
		`{"$set": {"a": {"$function": {}}}}`,
		`{"$push": {"tags": {"$each": ["a"], "$where": 1}}}`,
		`{"$pull": {"tags": {"$where": "1"}}}`,
		`{"$currentDate": {"at": "now"}}`,
		`{"$rename": {"a": 1}}`,
	}
	for _, text := range denied {
		d, err := ParseMongoDocument(text)
		require.NoError(t, err, text)
		assert.True(t, IsDenied(p.CheckUpdate(d)), text)
	}
}

func TestMongo_Documents(t *testing.T) {
	p := mongoPolicy()
	docs, err := ParseMongoArray(`[{"name": "a", "at": {"$date": "2026-01-01T00:00:00Z"}}, {"name": "b", "nested": {"x": [1, {"y": 2}]}}]`)
	require.NoError(t, err)
	assert.NoError(t, p.CheckDocuments(docs, 2))
	assert.True(t, IsDenied(p.CheckDocuments(docs, 1)), "more documents than the cap")

	for _, text := range []string{`[]`, `[1]`, `[{"$set": {"a": 1}}]`, `[{"a": {"$where": 1}}]`} {
		docs, err := ParseMongoArray(text)
		require.NoError(t, err, text)
		assert.True(t, IsDenied(p.CheckDocuments(docs, 10)), text)
	}
}
