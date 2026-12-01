// Package gateway is the single door between the MCP tools and the datasources: it resolves the
// environment, runs the policy, executes only what passed and audits every call, allowed or not.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/augusto/datasource-proxy/internal/policy"
	"github.com/augusto/datasource-proxy/internal/source"
	"github.com/augusto/datasource-proxy/internal/store"
)

// MySQLRunner is what the gateway needs from the MySQL datasource.
type MySQLRunner interface {
	QueryReadOnly(ctx context.Context, c store.Connection, statement string, limits source.Limits) (*source.Result, error)
}

type Gateway struct {
	store  *store.Store
	mysql  MySQLRunner
	policy *policy.MySQLReadPolicy
	limits source.Limits
}

func New(s *store.Store, mysql MySQLRunner) (*Gateway, error) {
	p, err := policy.NewMySQLReadPolicy()
	if err != nil {
		return nil, err
	}
	return &Gateway{store: s, mysql: mysql, policy: p, limits: source.DefaultLimits}, nil
}

// resolve finds the source inside the environment. An unknown environment or a source outside it is
// a denial, never a hint about what exists elsewhere.
func (g *Gateway) resolve(ctx context.Context, envName, sourceName string, kind store.Kind) (store.EnvSource, store.Connection, error) {
	env, err := g.store.EnvironmentByName(ctx, envName)
	if errors.Is(err, store.ErrNotFound) {
		return store.EnvSource{}, store.Connection{}, &policy.Denied{Reason: fmt.Sprintf("unknown environment %q", envName)}
	}
	if err != nil {
		return store.EnvSource{}, store.Connection{}, err
	}
	for _, src := range env.Sources {
		if src.Connection == sourceName {
			if src.Kind != kind {
				return src, store.Connection{}, &policy.Denied{Reason: fmt.Sprintf("source %q is %s, not %s", sourceName, src.Kind, kind)}
			}
			c, err := g.store.Connection(ctx, src.ConnectionID)
			return src, c, err
		}
	}
	return store.EnvSource{}, store.Connection{}, &policy.Denied{Reason: fmt.Sprintf("source %q is not in environment %q", sourceName, envName)}
}

func scopeOf(src store.EnvSource, c store.Connection) policy.Scope {
	names := make([]string, 0, len(src.Objects))
	for _, o := range src.Objects {
		names = append(names, o.Name)
	}
	return policy.NewScope(c.Database, names)
}

func (g *Gateway) audit(ctx context.Context, env, src, tool, statement string, started time.Time, rows int, err error) {
	entry := store.AuditEntry{Environment: env, Source: src, Tool: tool, Statement: statement, Rows: rows, Decision: store.DecisionAllow,
		DurationMS: time.Since(started).Milliseconds()}
	switch {
	case policy.IsDenied(err):
		entry.Decision, entry.Reason = store.DecisionDeny, err.Error()
	case err != nil:
		entry.Decision, entry.Reason = store.DecisionError, err.Error()
	}
	// An audit failure must not hide the call: the caller still gets its answer, the log line is lost.
	_ = g.store.Audit(ctx, entry)
}

// MySQLQuery runs one read statement in the environment's scope.
func (g *Gateway) MySQLQuery(ctx context.Context, envName, sourceName, statement string, maxRows int) (result *source.Result, err error) {
	started := time.Now()
	defer func() {
		rows := 0
		if result != nil {
			rows = len(result.Rows)
		}
		g.audit(ctx, envName, sourceName, "mysql_query", statement, started, rows, err)
	}()

	src, c, err := g.resolve(ctx, envName, sourceName, store.KindMySQL)
	if err != nil {
		return nil, err
	}
	if err := g.policy.Check(statement, scopeOf(src, c)); err != nil {
		return nil, err
	}
	limits := g.limits
	if maxRows > 0 && maxRows < limits.MaxRows {
		limits.MaxRows = maxRows
	}
	return g.mysql.QueryReadOnly(ctx, c, statement, limits)
}

var identifier = regexp.MustCompile(`^[A-Za-z0-9_$]{1,64}$`)

// MySQLDescribeTable lists the columns of one table in scope.
func (g *Gateway) MySQLDescribeTable(ctx context.Context, envName, sourceName, table string) (result *source.Result, err error) {
	statement := "SHOW COLUMNS FROM " + table
	started := time.Now()
	defer func() {
		rows := 0
		if result != nil {
			rows = len(result.Rows)
		}
		g.audit(ctx, envName, sourceName, "mysql_describe_table", statement, started, rows, err)
	}()

	src, c, err := g.resolve(ctx, envName, sourceName, store.KindMySQL)
	if err != nil {
		return nil, err
	}
	if !identifier.MatchString(table) {
		return nil, &policy.Denied{Reason: "invalid table name"}
	}
	// The same check as a query on the table: the scope decides, the statement is never user text.
	if err := g.policy.Check("SELECT * FROM `"+table+"`", scopeOf(src, c)); err != nil {
		return nil, err
	}
	return g.mysql.QueryReadOnly(ctx, c, "SHOW COLUMNS FROM `"+table+"`", g.limits)
}

// MySQLListTables lists the tables the environment exposes. A wildcard scope lists the database.
func (g *Gateway) MySQLListTables(ctx context.Context, envName, sourceName string) (tables []string, err error) {
	started := time.Now()
	defer func() { g.audit(ctx, envName, sourceName, "mysql_list_tables", "", started, len(tables), err) }()

	src, c, err := g.resolve(ctx, envName, sourceName, store.KindMySQL)
	if err != nil {
		return nil, err
	}
	wildcard := false
	for _, o := range src.Objects {
		if o.Name == "*" {
			wildcard = true
			continue
		}
		tables = append(tables, o.Name)
	}
	if !wildcard {
		return tables, nil
	}
	res, err := g.mysql.QueryReadOnly(ctx, c, "SHOW TABLES", g.limits)
	if err != nil {
		return nil, err
	}
	tables = tables[:0]
	for _, row := range res.Rows {
		if len(row) > 0 {
			tables = append(tables, strings.TrimSpace(fmt.Sprint(row[0])))
		}
	}
	return tables, nil
}

// EnvironmentView is what the LLM may know about an environment: names, modes and descriptions,
// never hosts, users or secrets.
type EnvironmentView struct {
	Name        string       `json:"name"`
	Description string       `json:"description,omitempty"`
	Sources     []SourceView `json:"sources"`
}

type SourceView struct {
	Name    string            `json:"name"`
	Kind    store.Kind        `json:"kind"`
	Mode    store.Mode        `json:"mode"`
	Objects []store.EnvObject `json:"objects"`
}

func view(e store.Environment) EnvironmentView {
	v := EnvironmentView{Name: e.Name, Description: e.Description, Sources: []SourceView{}}
	for _, s := range e.Sources {
		objs := s.Objects
		if objs == nil {
			objs = []store.EnvObject{}
		}
		v.Sources = append(v.Sources, SourceView{Name: s.Connection, Kind: s.Kind, Mode: s.Mode, Objects: objs})
	}
	return v
}

func (g *Gateway) Environments(ctx context.Context) ([]EnvironmentView, error) {
	envs, err := g.store.Environments(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]EnvironmentView, 0, len(envs))
	for _, e := range envs {
		out = append(out, view(e))
	}
	return out, nil
}

func (g *Gateway) Environment(ctx context.Context, name string) (EnvironmentView, error) {
	e, err := g.store.EnvironmentByName(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return EnvironmentView{}, &policy.Denied{Reason: fmt.Sprintf("unknown environment %q", name)}
	}
	if err != nil {
		return EnvironmentView{}, err
	}
	return view(e), nil
}
