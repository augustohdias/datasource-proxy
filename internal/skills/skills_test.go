package skills

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/augusto/datasource-proxy/internal/store"
)

func newSkillsDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name := range Folders {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, name), 0o755))
	}
	return dir
}

func write(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

func TestValidate(t *testing.T) {
	assert.Error(t, Validate("relative/path"))
	assert.Error(t, Validate(filepath.Join(t.TempDir(), "missing")))

	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "sql"), 0o755))
	assert.ErrorContains(t, Validate(dir), "mongodb, qdrant")

	assert.NoError(t, Validate(newSkillsDir(t)))
}

func TestLoad_ReadsEachFolderAsItsKind(t *testing.T) {
	dir := newSkillsDir(t)
	write(t, filepath.Join(dir, "sql", "campaigns.md"), "---\ncollection: campaigns\nenvironment: prod\ndatabase: appdb\n---\nUma linha por campanha.\n")
	write(t, filepath.Join(dir, "sql", "nested", "groups.md"), "---\ntable: creator_groups\nenvironment: prod\n---\nGrupos.")
	write(t, filepath.Join(dir, "mongodb", "creators.md"), "\xef\xbb\xbf---\r\ncollection: creators\r\nenvironment: prod\r\n---\r\nPerfis.\r\n")
	write(t, filepath.Join(dir, "qdrant", "notes.txt"), "ignored")

	got, problems := Load(dir)

	assert.Empty(t, problems)
	require.Len(t, got, 3)
	byName := map[string]Skill{}
	for _, s := range got {
		byName[s.Collection] = s
	}
	assert.Equal(t, store.KindMySQL, byName["campaigns"].Kind)
	assert.Equal(t, "appdb", byName["campaigns"].Database)
	assert.Equal(t, "Uma linha por campanha.", byName["campaigns"].Body)
	assert.Equal(t, store.KindMySQL, byName["creator_groups"].Kind, "table is accepted as an alias of collection")
	assert.Equal(t, store.KindMongoDB, byName["creators"].Kind)
	assert.Equal(t, "Perfis.", byName["creators"].Body)
}

func TestLoad_ReportsBadFiles(t *testing.T) {
	dir := newSkillsDir(t)
	write(t, filepath.Join(dir, "sql", "no-front.md"), "just text")
	write(t, filepath.Join(dir, "sql", "open.md"), "---\ncollection: a\nenvironment: prod\n")
	write(t, filepath.Join(dir, "sql", "no-env.md"), "---\ncollection: a\n---\nx")
	write(t, filepath.Join(dir, "sql", "a.md"), "---\ncollection: dup\nenvironment: prod\n---\nfirst")
	write(t, filepath.Join(dir, "sql", "b.md"), "---\ncollection: DUP\nenvironment: prod\n---\nsecond")
	write(t, filepath.Join(dir, "sql", "big.md"), "---\ncollection: big\nenvironment: prod\n---\n"+string(make([]byte, MaxFileSize)))
	require.NoError(t, os.Symlink("/etc/passwd", filepath.Join(dir, "sql", "link.md")))

	got, problems := Load(dir)

	require.Len(t, got, 1)
	assert.Equal(t, "first", got[0].Body)
	assert.Len(t, problems, 6)
}

func TestSkill_Matches(t *testing.T) {
	s := Skill{Kind: store.KindMySQL, Collection: "campaigns", Environment: "prod"}
	assert.True(t, s.Matches("prod", store.KindMySQL, "appdb", "Campaigns"))
	assert.False(t, s.Matches("staging", store.KindMySQL, "appdb", "campaigns"))
	assert.False(t, s.Matches("prod", store.KindMongoDB, "appdb", "campaigns"))

	s.Database = "appdb"
	assert.True(t, s.Matches("prod", store.KindMySQL, "appdb", "campaigns"))
	assert.False(t, s.Matches("prod", store.KindMySQL, "otherdb", "campaigns"), "a named database must be the source's")
}
