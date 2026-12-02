package store

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseMongoURI_Atlas(t *testing.T) {
	c, pw, err := ParseMongoURI(Connection{Name: "social", Kind: KindMongoDB},
		"mongodb+srv://app%40ro:p%40ss%2Fw@cluster0.example.net/social?retryWrites=true&w=majority&AppName=compass")
	require.NoError(t, err)
	require.NotNil(t, pw)
	assert.Equal(t, "p@ss/w", *pw)
	assert.Equal(t, "app@ro", c.Username)
	assert.Equal(t, "cluster0.example.net", c.Host)
	assert.Zero(t, c.Port)
	assert.Equal(t, "social", c.Database)
	assert.Equal(t, TLSVerify, c.TLS, "mongodb+srv turns TLS on")
	assert.Equal(t, "appName=compass&retryWrites=true&w=majority", c.Options)
	require.NoError(t, validateConnection(c))

	assert.Equal(t, "mongodb+srv://app%40ro@cluster0.example.net/social?appName=compass&retryWrites=true&w=majority", MongoURI(c),
		"the string shown back has no password")
	again, pw, err := ParseMongoURI(c, MongoURI(c))
	require.NoError(t, err)
	assert.Nil(t, pw, "no password keeps the stored one")
	assert.Equal(t, c, again)
}

func TestParseMongoURI_SeedList(t *testing.T) {
	c, pw, err := ParseMongoURI(Connection{Name: "s", Kind: KindMongoDB}, "mongodb://a.local,b.local:27018/social?replicaSet=rs0&tls=true&tlsAllowInvalidCertificates=true")
	require.NoError(t, err)
	assert.Nil(t, pw)
	assert.Equal(t, "a.local:27017,b.local:27018", c.Host)
	assert.Equal(t, 27017, c.Port)
	assert.Equal(t, TLSSkipVerify, c.TLS)
	assert.Equal(t, "replicaSet=rs0", c.Options)
	require.NoError(t, validateConnection(c))

	c, _, err = ParseMongoURI(Connection{}, "mongodb://localhost/social")
	require.NoError(t, err)
	assert.Equal(t, "localhost", c.Host)
	assert.Equal(t, 27017, c.Port)
	assert.Equal(t, TLSOff, c.TLS)
	assert.Equal(t, "mongodb://localhost:27017/social", MongoURI(c))
}

func TestParseMongoURI_Refuses(t *testing.T) {
	for _, uri := range []string{
		"postgres://h/db",
		"mongodb+srv://cluster.example.net",
		"mongodb+srv://cluster.example.net:27017/social",
		"mongodb+srv://a.net,b.net/social",
		"mongodb://h:99999/social",
		"mongodb://h/social?tls=maybe",
	} {
		_, _, err := ParseMongoURI(Connection{}, uri)
		assert.Error(t, err, uri)
	}
	c, _, err := ParseMongoURI(Connection{Name: "s", Kind: KindMongoDB}, "mongodb://h/social?tlsCAFile=/etc/x")
	require.NoError(t, err)
	assert.Error(t, validateConnection(c), "options outside the allowlist are still refused on save")
}
