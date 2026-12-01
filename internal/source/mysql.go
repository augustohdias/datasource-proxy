// Package source dials the datasources and runs what the policy already accepted.
package source

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/augusto/datasource-proxy/internal/store"
)

// Limits bound what one call can return.
type Limits struct {
	MaxRows  int
	MaxBytes int
	Timeout  time.Duration
}

var DefaultLimits = Limits{MaxRows: 1000, MaxBytes: 1 << 20, Timeout: 30 * time.Second}

type Result struct {
	Columns   []string `json:"columns"`
	Rows      [][]any  `json:"rows"`
	Truncated bool     `json:"truncated"`
}

// MySQLPool keeps one *sql.DB per connection, rebuilt when the connection changes.
type MySQLPool struct {
	store *store.Store
	mu    sync.Mutex
	dbs   map[int64]*sql.DB
}

func NewMySQLPool(s *store.Store) *MySQLPool {
	return &MySQLPool{store: s, dbs: map[int64]*sql.DB{}}
}

// Forget closes the pool of a connection, so the next call dials with its current settings.
func (p *MySQLPool) Forget(connectionID int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if db, ok := p.dbs[connectionID]; ok {
		db.Close()
		delete(p.dbs, connectionID)
	}
}

func (p *MySQLPool) db(ctx context.Context, c store.Connection) (*sql.DB, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if db, ok := p.dbs[c.ID]; ok {
		return db, nil
	}
	password, err := p.store.Secret(ctx, c)
	if err != nil {
		return nil, fmt.Errorf("opening the connection secret: %w", err)
	}
	cfg := mysql.NewConfig()
	cfg.User = c.Username
	cfg.Passwd = password
	cfg.Net = "tcp"
	cfg.Addr = net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	cfg.DBName = c.Database
	cfg.ParseTime = true
	cfg.Loc = time.UTC
	cfg.Timeout = 10 * time.Second
	cfg.MultiStatements = false
	switch c.TLS {
	case store.TLSVerify:
		cfg.TLSConfig = "true"
	case store.TLSSkipVerify:
		cfg.TLSConfig = "skip-verify"
	default:
		cfg.TLSConfig = "false"
	}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(4)
	db.SetConnMaxIdleTime(5 * time.Minute)
	p.dbs[c.ID] = db
	return db, nil
}

// Ping checks that the connection dials and authenticates.
func (p *MySQLPool) Ping(ctx context.Context, c store.Connection) error {
	db, err := p.db(ctx, c)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return db.PingContext(ctx)
}

// QueryReadOnly runs the statement inside a READ ONLY transaction, so the server itself refuses any
// write the policy might have missed. The transaction is always rolled back.
func (p *MySQLPool) QueryReadOnly(ctx context.Context, c store.Connection, statement string, limits Limits) (*Result, error) {
	db, err := p.db(ctx, c)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, limits.Timeout)
	defer cancel()

	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, statement)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	result := &Result{Columns: columns, Rows: [][]any{}}
	size := 0
	for rows.Next() {
		if len(result.Rows) >= limits.MaxRows || size >= limits.MaxBytes {
			result.Truncated = true
			break
		}
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			return nil, err
		}
		for i, v := range values {
			switch x := v.(type) {
			case []byte:
				values[i] = string(x)
				size += len(x)
			case time.Time:
				values[i] = x.Format(time.RFC3339Nano)
				size += 32
			default:
				size += 16
			}
		}
		result.Rows = append(result.Rows, values)
	}
	return result, rows.Err()
}
