// Package store keeps the configuration and the audit log in a local SQLite file. Secrets are sealed by
// the vault before they reach the file and opened only to dial a datasource.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"

	"github.com/augusto/datasource-proxy/internal/vault"
)

type Kind string

const (
	KindMySQL   Kind = "mysql"
	KindMongoDB Kind = "mongodb"
	KindQdrant  Kind = "qdrant"
)

func (k Kind) Valid() bool { return k == KindMySQL || k == KindMongoDB || k == KindQdrant }

type Mode string

const (
	ModeRead  Mode = "read"
	ModeWrite Mode = "write"
)

func (m Mode) Valid() bool { return m == ModeRead || m == ModeWrite }

// TLS modes for the datasource connection.
const (
	TLSVerify     = "verify"
	TLSSkipVerify = "skip-verify"
	TLSOff        = "off"
)

type Connection struct {
	ID       int64
	UID      string
	Name     string
	Kind     Kind
	Host     string
	Port     int
	Username string
	Database string
	TLS      string
	// Options are extra URI options of a MongoDB connection, as a query string (authSource=admin&...).
	Options   string
	HasSecret bool
}

type Environment struct {
	ID          int64
	Name        string
	Description string
	// MaxAffectedRows caps the rows one write may change; a write above it is rolled back.
	MaxAffectedRows int
	Sources         []EnvSource
}

// DefaultMaxAffectedRows is the cap of a new environment.
const DefaultMaxAffectedRows = 100

// EnvSource is one connection inside an environment, with its mode and the objects it exposes.
type EnvSource struct {
	ConnectionID int64
	Connection   string
	Kind         Kind
	Database     string
	Mode         Mode
	Objects      []EnvObject
	// Protected are the fields the LLM must never see or use, as "object.field" ("*.field" for every
	// object of the source).
	Protected []string
}

// EnvObject is a table or collection the environment exposes, with how the LLM should use it.
type EnvObject struct {
	Name        string
	Description string
}

type AuditEntry struct {
	ID          int64
	At          time.Time
	Environment string
	Source      string
	Tool        string
	Statement   string
	Decision    string
	Reason      string
	Rows        int
	DurationMS  int64
	// Session is the write session that authorized the call; empty for reads.
	Session string
}

// Audit decisions.
const (
	DecisionAllow = "allow"
	DecisionDeny  = "deny"
	DecisionError = "error"
)

var ErrNotFound = errors.New("not found")

type Store struct {
	db    *sql.DB
	vault *vault.Vault
}

const schema = `
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS connections (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	uid TEXT NOT NULL UNIQUE,
	name TEXT NOT NULL UNIQUE,
	kind TEXT NOT NULL,
	host TEXT NOT NULL,
	port INTEGER NOT NULL,
	username TEXT NOT NULL DEFAULT '',
	database TEXT NOT NULL DEFAULT '',
	tls TEXT NOT NULL DEFAULT 'verify',
	secret BLOB
);
CREATE TABLE IF NOT EXISTS environments (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS env_sources (
	env_id INTEGER NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
	connection_id INTEGER NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
	mode TEXT NOT NULL,
	PRIMARY KEY (env_id, connection_id)
);
CREATE TABLE IF NOT EXISTS env_objects (
	env_id INTEGER NOT NULL,
	connection_id INTEGER NOT NULL,
	name TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (env_id, connection_id, name),
	FOREIGN KEY (env_id, connection_id) REFERENCES env_sources(env_id, connection_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS env_protected (
	env_id INTEGER NOT NULL,
	connection_id INTEGER NOT NULL,
	path TEXT NOT NULL,
	PRIMARY KEY (env_id, connection_id, path),
	FOREIGN KEY (env_id, connection_id) REFERENCES env_sources(env_id, connection_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS audit (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	at TEXT NOT NULL,
	environment TEXT NOT NULL,
	source TEXT NOT NULL,
	tool TEXT NOT NULL,
	statement TEXT NOT NULL,
	decision TEXT NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	rows INTEGER NOT NULL DEFAULT 0,
	duration_ms INTEGER NOT NULL DEFAULT 0
);
-- The audit log is append only.
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append only'); END;
`

func Open(path string, v *vault.Vault) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrating the store: %w", err)
	}
	if err := addColumn(db, "audit", "session", "TEXT NOT NULL DEFAULT ''"); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrating the store: %w", err)
	}
	if err := addColumn(db, "environments", "max_affected_rows", "INTEGER NOT NULL DEFAULT 100"); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrating the store: %w", err)
	}
	if err := addColumn(db, "connections", "options", "TEXT NOT NULL DEFAULT ''"); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrating the store: %w", err)
	}
	return &Store{db: db, vault: v}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// addColumn adds a column to a table created by an older version, once.
func addColumn(db *sql.DB, table, column, definition string) error {
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if name == column {
			return nil
		}
	}
	_, err = db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + column + ` ` + definition)
	return err
}

// --- settings ---

func (s *Store) Setting(ctx context.Context, key string) ([]byte, error) {
	var v []byte
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return v, err
}

func (s *Store) SetSetting(ctx context.Context, key string, value []byte) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
	return err
}

// SealedSetting reads a setting stored with SetSealedSetting.
func (s *Store) SealedSetting(ctx context.Context, key string) ([]byte, error) {
	v, err := s.Setting(ctx, key)
	if err != nil {
		return nil, err
	}
	return s.vault.Open(v, "setting:"+key)
}

func (s *Store) SetSealedSetting(ctx context.Context, key string, value []byte) error {
	sealed, err := s.vault.Seal(value, "setting:"+key)
	if err != nil {
		return err
	}
	return s.SetSetting(ctx, key, sealed)
}

// --- connections ---

const connectionColumns = `id, uid, name, kind, host, port, username, database, tls, options, secret IS NOT NULL`

func scanConnection(row interface{ Scan(...any) error }) (Connection, error) {
	var c Connection
	err := row.Scan(&c.ID, &c.UID, &c.Name, &c.Kind, &c.Host, &c.Port, &c.Username, &c.Database, &c.TLS, &c.Options, &c.HasSecret)
	return c, err
}

func (s *Store) Connections(ctx context.Context) ([]Connection, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+connectionColumns+` FROM connections ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Connection
	for rows.Next() {
		c, err := scanConnection(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) Connection(ctx context.Context, id int64) (Connection, error) {
	c, err := scanConnection(s.db.QueryRowContext(ctx, `SELECT `+connectionColumns+` FROM connections WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

func validateConnection(c Connection) error {
	switch {
	case strings.TrimSpace(c.Name) == "":
		return errors.New("name is required")
	case !c.Kind.Valid():
		return fmt.Errorf("unknown kind %q", c.Kind)
	case strings.TrimSpace(c.Host) == "":
		return errors.New("host is required")
	case c.Port == 0 && c.Kind == KindMongoDB:
		// mongodb+srv: the port comes from the DNS lookup.
	case c.Port <= 0 || c.Port > 65535:
		return errors.New("port must be between 1 and 65535")
	}
	if c.TLS != TLSVerify && c.TLS != TLSSkipVerify && c.TLS != TLSOff {
		return fmt.Errorf("unknown TLS mode %q", c.TLS)
	}
	return validateOptions(c)
}

// mongoOptions are the URI options a MongoDB connection may set. TLS has its own field, and anything
// else is refused rather than passed to the driver unchecked.
var mongoOptions = map[string]bool{
	"authSource": true, "authMechanism": true, "replicaSet": true, "readPreference": true,
	"directConnection": true, "appName": true, "retryWrites": true, "retryReads": true, "w": true,
	"readConcernLevel": true, "maxPoolSize": true, "connectTimeoutMS": true, "serverSelectionTimeoutMS": true,
	"loadBalanced": true, "compressors": true,
}

func validateOptions(c Connection) error {
	if strings.TrimSpace(c.Options) == "" {
		return nil
	}
	if c.Kind != KindMongoDB {
		return errors.New("options are only for MongoDB connections")
	}
	q, err := url.ParseQuery(c.Options)
	if err != nil {
		return fmt.Errorf("options must be a query string like authSource=admin&replicaSet=rs0: %w", err)
	}
	for key := range q {
		if !mongoOptions[key] {
			return fmt.Errorf("option %q is not allowed", key)
		}
	}
	return nil
}

// SaveConnection creates (ID 0) or updates a connection. A nil password keeps the stored one.
func (s *Store) SaveConnection(ctx context.Context, c Connection, password *string) (int64, error) {
	if err := validateConnection(c); err != nil {
		return 0, err
	}
	if c.ID == 0 {
		c.UID = uuid.NewString()
		res, err := s.db.ExecContext(ctx, `INSERT INTO connections (uid, name, kind, host, port, username, database, tls, options) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.UID, c.Name, c.Kind, c.Host, c.Port, c.Username, c.Database, c.TLS, c.Options)
		if err != nil {
			return 0, err
		}
		if c.ID, err = res.LastInsertId(); err != nil {
			return 0, err
		}
	} else {
		current, err := s.Connection(ctx, c.ID)
		if err != nil {
			return 0, err
		}
		c.UID = current.UID
		if _, err := s.db.ExecContext(ctx, `UPDATE connections SET name = ?, kind = ?, host = ?, port = ?, username = ?, database = ?, tls = ?, options = ? WHERE id = ?`,
			c.Name, c.Kind, c.Host, c.Port, c.Username, c.Database, c.TLS, c.Options, c.ID); err != nil {
			return 0, err
		}
	}
	if password != nil {
		sealed, err := s.vault.Seal([]byte(*password), "connection:"+c.UID)
		if err != nil {
			return 0, err
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE connections SET secret = ? WHERE id = ?`, sealed, c.ID); err != nil {
			return 0, err
		}
	}
	return c.ID, nil
}

func (s *Store) DeleteConnection(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM connections WHERE id = ?`, id)
	return err
}

// Secret opens the connection's password. Only the datasource dialers call it.
func (s *Store) Secret(ctx context.Context, c Connection) (string, error) {
	var sealed []byte
	if err := s.db.QueryRowContext(ctx, `SELECT secret FROM connections WHERE id = ?`, c.ID).Scan(&sealed); err != nil {
		return "", err
	}
	if sealed == nil {
		return "", nil
	}
	plain, err := s.vault.Open(sealed, "connection:"+c.UID)
	return string(plain), err
}

// --- environments ---

func (s *Store) Environments(ctx context.Context) ([]Environment, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM environments ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	out := make([]Environment, 0, len(ids))
	for _, id := range ids {
		e, err := s.Environment(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

func (s *Store) EnvironmentByName(ctx context.Context, name string) (Environment, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM environments WHERE name = ?`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return Environment{}, ErrNotFound
	}
	if err != nil {
		return Environment{}, err
	}
	return s.Environment(ctx, id)
}

func (s *Store) Environment(ctx context.Context, id int64) (Environment, error) {
	var e Environment
	err := s.db.QueryRowContext(ctx, `SELECT id, name, description, max_affected_rows FROM environments WHERE id = ?`, id).Scan(&e.ID, &e.Name, &e.Description, &e.MaxAffectedRows)
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrNotFound
	}
	if err != nil {
		return e, err
	}

	rows, err := s.db.QueryContext(ctx, `SELECT es.connection_id, c.name, c.kind, c.database, es.mode FROM env_sources es JOIN connections c ON c.id = es.connection_id WHERE es.env_id = ? ORDER BY c.name`, id)
	if err != nil {
		return e, err
	}
	for rows.Next() {
		var src EnvSource
		if err := rows.Scan(&src.ConnectionID, &src.Connection, &src.Kind, &src.Database, &src.Mode); err != nil {
			rows.Close()
			return e, err
		}
		e.Sources = append(e.Sources, src)
	}
	rows.Close()

	for i := range e.Sources {
		objs, err := s.db.QueryContext(ctx, `SELECT name, description FROM env_objects WHERE env_id = ? AND connection_id = ? ORDER BY name`, id, e.Sources[i].ConnectionID)
		if err != nil {
			return e, err
		}
		for objs.Next() {
			var o EnvObject
			if err := objs.Scan(&o.Name, &o.Description); err != nil {
				objs.Close()
				return e, err
			}
			e.Sources[i].Objects = append(e.Sources[i].Objects, o)
		}
		objs.Close()

		paths, err := s.db.QueryContext(ctx, `SELECT path FROM env_protected WHERE env_id = ? AND connection_id = ? ORDER BY path`, id, e.Sources[i].ConnectionID)
		if err != nil {
			return e, err
		}
		for paths.Next() {
			var path string
			if err := paths.Scan(&path); err != nil {
				paths.Close()
				return e, err
			}
			e.Sources[i].Protected = append(e.Sources[i].Protected, path)
		}
		paths.Close()
	}
	return e, nil
}

// ValidateProtected checks a protected field: "object.field", where the object may be "*" and the
// field may be a dotted path.
func ValidateProtected(path string) error {
	object, field, ok := strings.Cut(strings.TrimSpace(path), ".")
	if !ok || object == "" || field == "" || strings.HasSuffix(field, ".") || strings.Contains(field, "..") || strings.ContainsAny(path, " $") {
		return fmt.Errorf("protected field %q must be written as object.field (or *.field)", path)
	}
	return nil
}

// SaveEnvironment creates (ID 0) or replaces an environment with its sources and objects, atomically.
func (s *Store) SaveEnvironment(ctx context.Context, e Environment) (int64, error) {
	if strings.TrimSpace(e.Name) == "" {
		return 0, errors.New("name is required")
	}
	if e.MaxAffectedRows <= 0 {
		e.MaxAffectedRows = DefaultMaxAffectedRows
	}
	for _, src := range e.Sources {
		if !src.Mode.Valid() {
			return 0, fmt.Errorf("unknown mode %q", src.Mode)
		}
		for _, path := range src.Protected {
			if err := ValidateProtected(path); err != nil {
				return 0, err
			}
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	if e.ID == 0 {
		res, err := tx.ExecContext(ctx, `INSERT INTO environments (name, description, max_affected_rows) VALUES (?, ?, ?)`, e.Name, e.Description, e.MaxAffectedRows)
		if err != nil {
			return 0, err
		}
		if e.ID, err = res.LastInsertId(); err != nil {
			return 0, err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `UPDATE environments SET name = ?, description = ?, max_affected_rows = ? WHERE id = ?`, e.Name, e.Description, e.MaxAffectedRows, e.ID); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM env_sources WHERE env_id = ?`, e.ID); err != nil {
			return 0, err
		}
	}
	for _, src := range e.Sources {
		if _, err := tx.ExecContext(ctx, `INSERT INTO env_sources (env_id, connection_id, mode) VALUES (?, ?, ?)`, e.ID, src.ConnectionID, src.Mode); err != nil {
			return 0, err
		}
		for _, o := range src.Objects {
			if _, err := tx.ExecContext(ctx, `INSERT INTO env_objects (env_id, connection_id, name, description) VALUES (?, ?, ?, ?)`,
				e.ID, src.ConnectionID, strings.TrimSpace(o.Name), strings.TrimSpace(o.Description)); err != nil {
				return 0, err
			}
		}
		for _, path := range src.Protected {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO env_protected (env_id, connection_id, path) VALUES (?, ?, ?)`,
				e.ID, src.ConnectionID, strings.ToLower(strings.TrimSpace(path))); err != nil {
				return 0, err
			}
		}
	}
	return e.ID, tx.Commit()
}

func (s *Store) DeleteEnvironment(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM environments WHERE id = ?`, id)
	return err
}

// --- audit ---

func (s *Store) Audit(ctx context.Context, a AuditEntry) error {
	if a.At.IsZero() {
		a.At = time.Now()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit (at, environment, source, tool, statement, decision, reason, rows, duration_ms, session) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.At.UTC().Format(time.RFC3339Nano), a.Environment, a.Source, a.Tool, a.Statement, a.Decision, a.Reason, a.Rows, a.DurationMS, a.Session)
	return err
}

func (s *Store) AuditLog(ctx context.Context, limit int) ([]AuditEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, at, environment, source, tool, statement, decision, reason, rows, duration_ms, session FROM audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var a AuditEntry
		var at string
		if err := rows.Scan(&a.ID, &at, &a.Environment, &a.Source, &a.Tool, &a.Statement, &a.Decision, &a.Reason, &a.Rows, &a.DurationMS, &a.Session); err != nil {
			return nil, err
		}
		a.At, _ = time.Parse(time.RFC3339Nano, at)
		out = append(out, a)
	}
	return out, rows.Err()
}
