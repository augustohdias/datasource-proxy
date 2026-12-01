package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"
)

func TestProtected_Conflicts(t *testing.T) {
	p := NewProtected([]string{"creators.contact.email", "*.cpf"})
	for _, path := range []string{"contact.email", "Contact.Email", "contact", "contact.email.domain", "cpf", "contact[].email", "contact.0.email", "contact.$.email"} {
		_, hit := p.Conflicts("creators", path)
		assert.True(t, hit, path)
	}
	for _, path := range []string{"contact.phone", "emails", "name"} {
		_, hit := p.Conflicts("creators", path)
		assert.False(t, hit, path)
	}
	_, hit := p.Conflicts("posts", "cpf")
	assert.True(t, hit, "*.cpf applies to every object")
	_, hit = p.Conflicts("posts", "contact.email")
	assert.False(t, hit)
}

func TestMySQL_ProtectedColumns(t *testing.T) {
	p, err := NewMySQLReadPolicy()
	require.NoError(t, err)
	scope := NewScope("appdb", []string{"creators", "campaigns"}).WithProtected([]string{"creators.email", "*.cpf"})

	allowed := []string{
		"SELECT id, name FROM creators",
		"SELECT COUNT(*) FROM creators",
		"SELECT c.id FROM creators c JOIN campaigns k ON k.creator_id = c.id",
		"SELECT k.email FROM campaigns k",
		"SELECT * FROM (SELECT id FROM campaigns) d",
		"SELECT d.* FROM (SELECT id FROM creators) d",
	}
	for _, sql := range allowed {
		assert.NoError(t, p.Check(sql, scope), sql)
	}

	denied := []string{
		"SELECT email FROM creators",
		"SELECT c.email FROM creators c",
		"SELECT EMAIL AS e FROM creators",
		"SELECT id FROM creators WHERE email LIKE 'a%'",
		"SELECT id FROM creators ORDER BY email",
		"SELECT id FROM creators GROUP BY email",
		"SELECT CONCAT(name, email) FROM creators",
		"SELECT * FROM creators",
		"SELECT c.* FROM creators c",
		"SELECT id FROM campaigns WHERE cpf = '1'",
		"SELECT * FROM campaigns",
		"SELECT id FROM campaigns k WHERE EXISTS (SELECT 1 FROM creators c WHERE c.email = 'x')",
		"SELECT k.id FROM campaigns k WHERE k.id IN (SELECT id FROM creators WHERE email = 'x')",
		"SELECT c.id FROM creators c JOIN campaigns k USING (email)",
		"SELECT id FROM creators NATURAL JOIN campaigns",
		"SELECT email FROM campaigns JOIN creators ON creators.id = campaigns.creator_id",
	}
	for _, sql := range denied {
		assert.True(t, IsDenied(p.Check(sql, scope)), sql)
	}

	assert.True(t, IsDenied(p.CheckWrite("UPDATE creators SET email = 'x' WHERE id = 1", scope)))
	assert.True(t, IsDenied(p.CheckWrite("DELETE FROM creators WHERE email = 'x'", scope)), "a write count would answer a guess")
	assert.NoError(t, p.CheckWrite("UPDATE creators SET name = 'x' WHERE id = 1", scope))
}

func TestMongo_HideRewritesThePipeline(t *testing.T) {
	p := NewMongoPolicy(NewScope("social", []string{"creators", "campaigns"}).WithProtected([]string{"creators.email", "creators.contact.phone"}))

	pl, _ := ParseMongoArray(`[{"$match": {"email": "x"}}, {"$lookup": {"from": "creators", "localField": "c", "foreignField": "_id", "as": "c"}}, {"$unionWith": "creators"}]`)
	require.NoError(t, p.CheckPipeline(pl))
	hidden, err := p.Hide("creators", pl)
	require.NoError(t, err)

	unset := bson.D{{Key: "$unset", Value: bson.A{"contact.phone", "email"}}}
	assert.Equal(t, unset, hidden[0], "the protected fields go before the first stage")
	lookup := hidden[2].(bson.D)[0].Value.(bson.D)
	assert.Equal(t, bson.A{unset}, lookupValue(lookup, "pipeline"), "the joined documents are hidden too")
	union := hidden[3].(bson.D)[0].Value.(bson.D)
	assert.Equal(t, bson.A{unset}, lookupValue(union, "pipeline"))

	other, err := p.Hide("campaigns", bson.A{bson.D{{Key: "$match", Value: bson.D{}}}})
	require.NoError(t, err)
	assert.Len(t, other, 1, "a collection with no protected field is left as is")

	for _, text := range []string{
		`[{"$lookup": {"from": "creators", "localField": "x", "foreignField": "email", "as": "c"}}]`,
		`[{"$graphLookup": {"from": "creators", "startWith": "$a", "connectFromField": "a", "connectToField": "b", "as": "c"}}]`,
	} {
		pl, _ := ParseMongoArray(text)
		require.NoError(t, p.CheckPipeline(pl))
		_, err := p.Hide("campaigns", pl)
		assert.True(t, IsDenied(err), text)
	}
	pl, _ = ParseMongoArray(`[{"$geoNear": {"near": {"type": "Point", "coordinates": [0, 0]}, "distanceField": "d"}}]`)
	_, err = p.Hide("creators", pl)
	assert.True(t, IsDenied(err))
}

func TestMongo_WriteReferencesToProtectedFields(t *testing.T) {
	p := NewMongoPolicy(NewScope("social", []string{"creators"}).WithProtected([]string{"creators.contact.email"}))
	denied := []string{
		`{"contact.email": "x"}`,
		`{"contact": {"email": "x"}}`,
		`{"$or": [{"contact.email": {"$regex": "^a"}}]}`,
		`{"$expr": {"$eq": ["$contact.email", "x"]}}`,
		`{"$expr": {"$eq": ["$$ROOT", {}]}}`,
		`{"$set": {"contact.email": "x"}}`,
		`{"$unset": {"contact": ""}}`,
	}
	for _, text := range denied {
		d, err := ParseMongoDocument(text)
		require.NoError(t, err, text)
		assert.True(t, IsDenied(p.CheckWriteReferences("creators", d)), text)
	}
	ok, _ := ParseMongoDocument(`{"contact.phone": "1", "status": "$literal"}`)
	assert.NoError(t, p.CheckWriteReferences("creators", ok))
}

func TestQdrant_ProtectedPayload(t *testing.T) {
	p := NewQdrantPolicy(NewScope("", []string{"creators"}).WithProtected([]string{"creators.email", "creators.profile.cpf"}))

	payload, err := p.Payload("creators", nil, false)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"exclude": []string{"email", "profile.cpf"}}, payload)
	payload, err = p.Payload("creators", []string{"name"}, false)
	require.NoError(t, err)
	assert.Equal(t, []string{"name"}, payload)
	_, err = p.Payload("creators", []string{"profile"}, false)
	assert.True(t, IsDenied(err), "a parent of a protected field")

	for _, text := range []string{
		`{"must": [{"key": "email", "match": {"text": "a"}}]}`,
		`{"should": [{"is_empty": {"key": "email"}}]}`,
		`{"must": [{"nested": {"key": "profile", "filter": {"must": [{"key": "cpf", "match": {"value": "1"}}]}}}]}`,
		`{"must": [{"key": "profile[].cpf", "match": {"value": "1"}}]}`,
	} {
		f, err := ParseQdrantObject(text)
		require.NoError(t, err, text)
		assert.True(t, IsDenied(p.CheckFilterReferences("creators", f)), text)
	}
	f, _ := ParseQdrantObject(`{"must": [{"key": "country", "match": {"value": "BR"}}]}`)
	assert.NoError(t, p.CheckFilterReferences("creators", f))

	assert.True(t, IsDenied(p.CheckPayloadReferences("creators", map[string]any{"email": "x"})))
	assert.NoError(t, p.CheckPayloadReferences("creators", map[string]any{"status": "x"}))
}
