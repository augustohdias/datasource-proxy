package vault

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVault_SealsAndOpensBoundToPurpose(t *testing.T) {
	v, err := New(bytes.Repeat([]byte{7}, keySize))
	require.NoError(t, err)

	sealed, err := v.Seal([]byte("s3cret"), "connection:1")
	require.NoError(t, err)
	assert.NotContains(t, string(sealed), "s3cret")

	opened, err := v.Open(sealed, "connection:1")
	require.NoError(t, err)
	assert.Equal(t, "s3cret", string(opened))

	_, err = v.Open(sealed, "connection:2")
	assert.Error(t, err, "a secret sealed for one connection does not open for another")

	other, err := New(bytes.Repeat([]byte{8}, keySize))
	require.NoError(t, err)
	_, err = other.Open(sealed, "connection:1")
	assert.Error(t, err, "another key does not open it")
}
