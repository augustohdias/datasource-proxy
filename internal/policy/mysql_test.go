package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMySQLReadPolicy(t *testing.T) {
	p, err := NewMySQLReadPolicy()
	require.NoError(t, err)
	scope := NewScope("appdb", []string{"campaigns", "creator_groups"})

	allowed := []string{
		"SELECT * FROM campaigns",
		"select id from Campaigns where id = 1",
		"SELECT c.id, g.title FROM campaigns c JOIN creator_groups g ON g.campaign_id = c.id",
		"SELECT c.* FROM appdb.campaigns c",
		"SELECT id FROM campaigns WHERE id IN (SELECT campaign_id FROM creator_groups)",
		"WITH recent AS (SELECT id FROM campaigns) SELECT * FROM recent",
		"SELECT id FROM campaigns UNION SELECT campaign_id FROM creator_groups",
		"SELECT COUNT(*), NOW() FROM campaigns",
		"SELECT 1",
		"SELECT * FROM campaigns;",
	}
	for _, sql := range allowed {
		assert.NoError(t, p.Check(sql, scope), sql)
	}

	denied := []string{
		"",
		"DELETE FROM campaigns",
		"UPDATE campaigns SET title = 'x'",
		"INSERT INTO campaigns (id) VALUES (1)",
		"DROP TABLE campaigns",
		"TRUNCATE campaigns",
		"SHOW TABLES",
		"SET autocommit = 0",
		"CALL do_something()",
		"SELECT * FROM campaigns; DELETE FROM campaigns",
		"SELECT * FROM brands",
		"SELECT * FROM campaigns c JOIN brands b ON b.id = c.brand_id",
		"SELECT id FROM campaigns WHERE brand_id IN (SELECT id FROM brands)",
		"SELECT * FROM other_db.campaigns",
		"SELECT * FROM mysql.user",
		"SELECT * FROM information_schema.tables",
		"SELECT * FROM campaigns INTO OUTFILE '/tmp/x'",
		"SELECT * FROM campaigns FOR UPDATE",
		"SELECT * FROM campaigns LOCK IN SHARE MODE",
		"SELECT LOAD_FILE('/etc/passwd')",
		"SELECT SLEEP(100)",
		"SELECT BENCHMARK(1000000, MD5('x'))",
		"SELECT GET_LOCK('x', 10)",
		"WITH x AS (SELECT * FROM brands) SELECT * FROM x",
		"SELEC * FROM campaigns",
	}
	for _, sql := range denied {
		err := p.Check(sql, scope)
		assert.Error(t, err, sql)
		assert.True(t, IsDenied(err), sql)
	}
}

func TestMySQLReadPolicy_WildcardScope(t *testing.T) {
	p, err := NewMySQLReadPolicy()
	require.NoError(t, err)
	scope := NewScope("appdb", []string{"*"})

	assert.NoError(t, p.Check("SELECT * FROM anything", scope))
	assert.Error(t, p.Check("SELECT * FROM other_db.anything", scope), "the wildcard covers only the source database")
	assert.Error(t, p.Check("DELETE FROM anything", scope), "the wildcard never allows writes")
}

func TestMySQLReadPolicy_EmptyScopeDeniesEverything(t *testing.T) {
	p, err := NewMySQLReadPolicy()
	require.NoError(t, err)

	assert.Error(t, p.Check("SELECT * FROM campaigns", NewScope("appdb", nil)))
}

func TestMySQLWritePolicy(t *testing.T) {
	p, err := NewMySQLReadPolicy()
	require.NoError(t, err)
	scope := NewScope("appdb", []string{"campaigns", "creator_groups"})

	allowed := []string{
		"INSERT INTO campaigns (id, title) VALUES (1, 'x')",
		"INSERT INTO campaigns (id) SELECT campaign_id FROM creator_groups WHERE id = 1",
		"INSERT INTO campaigns (id, title) VALUES (1, 'x') ON DUPLICATE KEY UPDATE title = 'x'",
		"UPDATE campaigns SET title = 'x' WHERE id = 1",
		"UPDATE campaigns c JOIN creator_groups g ON g.campaign_id = c.id SET c.title = g.title WHERE g.id = 2",
		"DELETE FROM campaigns WHERE id = 1",
		"DELETE FROM appdb.campaigns WHERE id = 1 LIMIT 1",
	}
	for _, sql := range allowed {
		assert.NoError(t, p.CheckWrite(sql, scope), sql)
	}

	denied := []string{
		"UPDATE campaigns SET title = 'x'",
		"DELETE FROM campaigns",
		"REPLACE INTO campaigns (id) VALUES (1)",
		"INSERT INTO brands (id) VALUES (1)",
		"INSERT INTO campaigns (id) SELECT id FROM brands",
		"UPDATE campaigns SET title = 'x' WHERE brand_id IN (SELECT id FROM brands)",
		"DELETE FROM other_db.campaigns WHERE id = 1",
		"UPDATE campaigns SET title = LOAD_FILE('/etc/passwd') WHERE id = 1",
		"DROP TABLE campaigns",
		"ALTER TABLE campaigns ADD COLUMN x INT",
		"CREATE TABLE x (id INT)",
		"TRUNCATE campaigns",
		"RENAME TABLE campaigns TO c2",
		"GRANT ALL ON *.* TO 'x'@'%'",
		"SET GLOBAL read_only = 0",
		"SELECT * FROM campaigns",
		"DELETE FROM campaigns WHERE id = 1; DELETE FROM campaigns WHERE id = 2",
		"LOAD DATA INFILE '/tmp/x' INTO TABLE campaigns",
		"CALL wipe()",
	}
	for _, sql := range denied {
		err := p.CheckWrite(sql, scope)
		assert.Error(t, err, sql)
		assert.True(t, IsDenied(err), sql)
	}
}
