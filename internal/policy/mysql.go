// Package policy decides, before anything reaches a datasource, whether a request is allowed. Every
// check is deny by default: what the policy cannot prove safe is refused.
package policy

import (
	"errors"
	"fmt"
	"strings"

	"vitess.io/vitess/go/vt/sqlparser"
)

// Scope lists the objects (tables, collections) an environment exposes on one source. The wildcard
// "*" exposes every object of the source's default database; an empty scope exposes nothing.
type Scope struct {
	Objects   map[string]bool
	Database  string
	Protected Protected
}

// NewScope builds a scope from the configured object names, case-insensitive.
func NewScope(database string, objects []string) Scope {
	s := Scope{Objects: map[string]bool{}, Database: strings.ToLower(database)}
	for _, o := range objects {
		s.Objects[strings.ToLower(strings.TrimSpace(o))] = true
	}
	return s
}

// Allows reports whether the scope exposes the object.
func (s Scope) Allows(object string) bool { return s.allows(object) }

func (s Scope) allows(object string) bool {
	return s.Objects["*"] || s.Objects[strings.ToLower(object)]
}

// Denied is a refusal the caller can show as is: it never carries data or credentials.
type Denied struct{ Reason string }

func (d *Denied) Error() string { return "denied: " + d.Reason }

func deny(format string, args ...any) error { return &Denied{Reason: fmt.Sprintf(format, args...)} }

// IsDenied reports whether err is a policy refusal.
func IsDenied(err error) bool {
	var d *Denied
	return errors.As(err, &d)
}

// sideEffectFunctions run something beyond reading rows: files, sleeping, locks, server state.
var sideEffectFunctions = map[string]bool{
	"load_file": true, "sleep": true, "benchmark": true,
	"get_lock": true, "release_lock": true, "release_all_locks": true, "is_free_lock": true, "is_used_lock": true,
	"master_pos_wait": true, "source_pos_wait": true, "wait_for_executed_gtid_set": true, "wait_until_sql_thread_after_gtids": true,
	"sys_exec": true, "sys_eval": true,
}

// MySQLReadPolicy checks one SQL text: Check for a read session, CheckWrite for a write session.
type MySQLReadPolicy struct {
	parser *sqlparser.Parser
}

func NewMySQLReadPolicy() (*MySQLReadPolicy, error) {
	p, err := sqlparser.New(sqlparser.Options{MySQLServerVersion: "8.0.40"})
	if err != nil {
		return nil, err
	}
	return &MySQLReadPolicy{parser: p}, nil
}

// parseOne splits and parses exactly one statement.
func (p *MySQLReadPolicy) parseOne(sql string) (sqlparser.Statement, error) {
	pieces, err := p.parser.SplitStatementToPieces(sql)
	if err != nil {
		return nil, deny("could not split the statement: %v", err)
	}
	if len(pieces) != 1 {
		return nil, deny("exactly one statement per call, got %d", len(pieces))
	}
	stmt, err := p.parser.Parse(pieces[0])
	if err != nil {
		return nil, deny("could not parse the statement: %v", err)
	}
	return stmt, nil
}

// Check accepts exactly one SELECT (or UNION of SELECTs) whose every table is in scope, with no
// INTO, no locking clause and no side effect function. Anything else is denied.
func (p *MySQLReadPolicy) Check(sql string, scope Scope) error {
	stmt, err := p.parseOne(sql)
	if err != nil {
		return err
	}
	switch stmt.(type) {
	case *sqlparser.Select, *sqlparser.Union:
	default:
		return deny("only SELECT is allowed in a read session, got %T", stmt)
	}
	return checkTree(stmt, scope)
}

// CheckWrite accepts exactly one INSERT, UPDATE or DELETE whose every table is in scope. UPDATE and
// DELETE need a WHERE; REPLACE, DDL and anything else are denied.
func (p *MySQLReadPolicy) CheckWrite(sql string, scope Scope) error {
	stmt, err := p.parseOne(sql)
	if err != nil {
		return err
	}
	switch n := stmt.(type) {
	case *sqlparser.Insert:
		if n.Action != sqlparser.InsertAct {
			return deny("REPLACE is not allowed")
		}
	case *sqlparser.Update:
		if n.Where == nil {
			return deny("UPDATE without WHERE is not allowed")
		}
	case *sqlparser.Delete:
		if n.Where == nil {
			return deny("DELETE without WHERE is not allowed")
		}
	default:
		return deny("only INSERT, UPDATE and DELETE are allowed in a write session, got %T", stmt)
	}
	return checkTree(stmt, scope)
}

// checkTree walks the statement: no INTO, no locking read, no side effect function, and every table
// (outside the CTEs it defines) inside the scope.
func checkTree(stmt sqlparser.Statement, scope Scope) error {
	ctes := map[string]bool{}
	var violation error
	_ = sqlparser.Walk(func(node sqlparser.SQLNode) (bool, error) {
		switch n := node.(type) {
		case *sqlparser.CommonTableExpr:
			ctes[strings.ToLower(n.ID.String())] = true
		case *sqlparser.Select:
			if n.Into != nil {
				violation = deny("SELECT ... INTO is not allowed")
			} else if n.Lock != sqlparser.NoLock {
				violation = deny("locking reads are not allowed")
			}
		case *sqlparser.Union:
			if n.Into != nil {
				violation = deny("SELECT ... INTO is not allowed")
			} else if n.Lock != sqlparser.NoLock {
				violation = deny("locking reads are not allowed")
			}
		case *sqlparser.LockingFunc:
			violation = deny("lock functions are not allowed")
		case *sqlparser.FuncExpr:
			if name := n.Name.Lowered(); sideEffectFunctions[name] {
				violation = deny("function %s is not allowed", name)
			}
		}
		return violation == nil, nil
	}, stmt)
	if violation != nil {
		return violation
	}

	// Collect the tables after the CTEs are known, so a CTE name is not mistaken for a table.
	_ = sqlparser.Walk(func(node sqlparser.SQLNode) (bool, error) {
		switch node.(type) {
		// A column or star qualifier names a table alias, not a table: it was already checked in FROM.
		case *sqlparser.ColName, *sqlparser.StarExpr:
			return false, nil
		}
		t, ok := node.(sqlparser.TableName)
		if !ok || t.Name.IsEmpty() {
			return true, nil
		}
		name := strings.ToLower(t.Name.String())
		qualifier := strings.ToLower(t.Qualifier.String())
		// dual is MySQL's empty table, which the parser adds to a SELECT without FROM.
		if qualifier == "" && (ctes[name] || name == "dual") {
			return true, nil
		}
		if qualifier != "" && qualifier != scope.Database {
			violation = deny("database %s is outside the source", qualifier)
			return false, nil
		}
		if !scope.allows(name) {
			violation = deny("table %s is outside the environment scope", name)
			return false, nil
		}
		return true, nil
	}, stmt)
	if violation != nil || scope.Protected.Empty() {
		return violation
	}
	return checkProtected(stmt, scope.Protected, ctes)
}

// checkProtected denies any use of a protected column: in the select list, in WHERE, JOIN, GROUP BY,
// ORDER BY, functions or SET, so a protected value can neither be read nor guessed through a filter.
// An unqualified column is protected if any table of the statement protects that name. A star over a
// table with protected columns, NATURAL JOIN and USING on a protected column are denied too.
func checkProtected(stmt sqlparser.Statement, protected Protected, ctes map[string]bool) error {
	// alias (or table name) -> table, for every real table of the statement.
	tables := map[string]string{}
	var all []string
	_ = sqlparser.Walk(func(node sqlparser.SQLNode) (bool, error) {
		at, ok := node.(*sqlparser.AliasedTableExpr)
		if !ok {
			return true, nil
		}
		t, ok := at.Expr.(sqlparser.TableName)
		if !ok {
			return true, nil
		}
		name := strings.ToLower(t.Name.String())
		if t.Qualifier.IsEmpty() && (ctes[name] || name == "dual") {
			return true, nil
		}
		alias := name
		if !at.As.IsEmpty() {
			alias = strings.ToLower(at.As.String())
		}
		tables[alias] = name
		all = append(all, name)
		return true, nil
	}, stmt)

	// columnProtected checks one column against the table its qualifier names, or every table.
	columnProtected := func(qualifier, column string) (string, bool) {
		candidates := all
		if qualifier != "" {
			t, known := tables[strings.ToLower(qualifier)]
			if !known {
				// A derived table or CTE: its own query was checked column by column.
				return "", false
			}
			candidates = []string{t}
		}
		for _, t := range candidates {
			if _, hit := protected.Conflicts(t, column); hit {
				return t + "." + strings.ToLower(column), true
			}
		}
		return "", false
	}

	var violation error
	_ = sqlparser.Walk(func(node sqlparser.SQLNode) (bool, error) {
		switch n := node.(type) {
		case *sqlparser.ColName:
			if name, hit := columnProtected(n.Qualifier.Name.String(), n.Name.String()); hit {
				violation = deny("column %s is protected", name)
			}
		case *sqlparser.Select:
			// A star reads every column of the tables in its own FROM; a derived table there was
			// checked column by column.
			for _, expr := range n.SelectExprs.Exprs {
				star, ok := expr.(*sqlparser.StarExpr)
				if !ok {
					continue
				}
				if !star.TableName.IsEmpty() {
					if t, known := tables[strings.ToLower(star.TableName.Name.String())]; known && len(protected.Fields(t)) > 0 {
						violation = deny("table %s has protected columns: list the columns instead of %s.*", t, star.TableName.Name.String())
					}
					continue
				}
				for _, t := range fromTables(n.From, ctes) {
					if len(protected.Fields(t)) > 0 {
						violation = deny("table %s has protected columns: list the columns instead of *", t)
						break
					}
				}
			}
		case *sqlparser.JoinTableExpr:
			switch n.Join {
			case sqlparser.NaturalJoinType, sqlparser.NaturalLeftJoinType, sqlparser.NaturalRightJoinType:
				violation = deny("NATURAL JOIN is not allowed on a source with protected columns")
			}
			if n.Condition != nil {
				for _, col := range n.Condition.Using {
					if name, hit := columnProtected("", col.String()); hit {
						violation = deny("column %s is protected", name)
					}
				}
			}
		}
		return violation == nil, nil
	}, stmt)
	return violation
}

// fromTables lists the real tables a FROM clause reads directly, through joins but not into derived
// tables.
func fromTables(from []sqlparser.TableExpr, ctes map[string]bool) []string {
	var out []string
	var visit func(sqlparser.TableExpr)
	visit = func(te sqlparser.TableExpr) {
		switch x := te.(type) {
		case *sqlparser.AliasedTableExpr:
			if t, ok := x.Expr.(sqlparser.TableName); ok {
				name := strings.ToLower(t.Name.String())
				if !(t.Qualifier.IsEmpty() && (ctes[name] || name == "dual")) {
					out = append(out, name)
				}
			}
		case *sqlparser.JoinTableExpr:
			visit(x.LeftExpr)
			visit(x.RightExpr)
		case *sqlparser.ParenTableExpr:
			for _, inner := range x.Exprs {
				visit(inner)
			}
		}
	}
	for _, te := range from {
		visit(te)
	}
	return out
}
