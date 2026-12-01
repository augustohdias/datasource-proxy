// Package mcpserver exposes the gateway as MCP tools. The tools never see a host, user or password:
// they name an environment and a source, and the gateway does the rest.
package mcpserver

import (
	"context"
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/augusto/datasource-proxy/internal/gateway"
	"github.com/augusto/datasource-proxy/internal/source"
)

const instructions = `datasource-proxy gives access to the datasources the user configured.
Start with list_environments, then describe_environment to see each source's tables and how to use them.
Every call names an environment and a source. Anything outside the configured scope is denied by design:
do not try to work around a denial, tell the user which permission is missing instead.
Writes need a source in write mode and a 2FA unlock of the environment, valid for one hour. When a write
is denied for lack of an unlock, ask the user to run "! dsp unlock <environment> <code>" themselves.
Never ask the user for a 2FA code and never type one.`

type sourceInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"source name inside the environment"`
}

type envInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
}

type queryInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"MySQL source name inside the environment"`
	SQL         string `json:"sql" jsonschema:"exactly one SELECT statement over tables in the environment scope"`
	MaxRows     int    `json:"max_rows,omitempty" jsonschema:"optional cap on returned rows (server cap is 1000)"`
}

type executeInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"MySQL source in write mode inside the environment"`
	SQL         string `json:"sql" jsonschema:"exactly one INSERT, UPDATE or DELETE over tables in the environment scope; UPDATE and DELETE need a WHERE"`
}

type executeOutput struct {
	AffectedRows int64 `json:"affected_rows"`
}

type skillInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"source name inside the environment"`
	Object      string `json:"object" jsonschema:"table or collection listed in the source's skills"`
}

type skillOutput struct {
	Skill string `json:"skill"`
}

type tableInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"MySQL source name inside the environment"`
	Table       string `json:"table" jsonschema:"table name in the environment scope"`
}

type environmentsOutput struct {
	Environments []gateway.EnvironmentView `json:"environments"`
}

type tablesOutput struct {
	Tables []string `json:"tables"`
}

// NewServer builds the MCP server over the gateway.
func NewServer(g *gateway.Gateway, version string) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "datasource-proxy", Version: version}, &mcp.ServerOptions{Instructions: instructions})

	mcp.AddTool(s, &mcp.Tool{Name: "list_environments", Description: "List the environments, their sources, modes and exposed tables or collections."},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, environmentsOutput, error) {
			envs, err := g.Environments(ctx)
			return nil, environmentsOutput{Environments: envs}, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "describe_environment", Description: "Describe one environment: each source with its mode and the tables or collections it exposes, with the user's notes on how to use them."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in envInput) (*mcp.CallToolResult, gateway.EnvironmentView, error) {
			env, err := g.Environment(ctx, in.Environment)
			return nil, env, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "read_skill", Description: "Read the user's markdown guide for one table or collection in scope: what it holds, how it joins, which filters to use. Check it before querying an object listed in a source's skills."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in skillInput) (*mcp.CallToolResult, skillOutput, error) {
			body, err := g.ReadSkill(ctx, in.Environment, in.Source, in.Object)
			return nil, skillOutput{Skill: body}, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "mysql_list_tables", Description: "List the tables a MySQL source exposes in the environment."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in sourceInput) (*mcp.CallToolResult, tablesOutput, error) {
			tables, err := g.MySQLListTables(ctx, in.Environment, in.Source)
			if tables == nil {
				tables = []string{}
			}
			return nil, tablesOutput{Tables: tables}, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "mysql_describe_table", Description: "Show the columns of one table in the environment scope."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in tableInput) (*mcp.CallToolResult, *source.Result, error) {
			res, err := g.MySQLDescribeTable(ctx, in.Environment, in.Source, in.Table)
			return nil, res, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "mysql_query", Description: "Run one read-only SELECT on a MySQL source. Only tables in the environment scope are allowed; writes, INTO, locking reads and side effect functions are denied. Results are capped at 1000 rows and 1 MB."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in queryInput) (*mcp.CallToolResult, *source.Result, error) {
			res, err := g.MySQLQuery(ctx, in.Environment, in.Source, in.SQL, in.MaxRows)
			return nil, res, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "mysql_execute", Description: "Run one INSERT, UPDATE or DELETE on a MySQL source in write mode. Needs the environment unlocked by the user's 2FA (one hour). UPDATE and DELETE need a WHERE; DDL, REPLACE and anything else are denied. A write that changes more rows than the environment's cap is rolled back."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in executeInput) (*mcp.CallToolResult, executeOutput, error) {
			affected, err := g.MySQLExecute(ctx, in.Environment, in.Source, in.SQL)
			return nil, executeOutput{AffectedRows: affected}, err
		})

	return s
}

// Handler serves the MCP server over streamable HTTP behind a bearer token. The SDK also rejects
// requests whose Host is not localhost, which blocks DNS rebinding from a browser.
func Handler(s *mcp.Server, token func() string) http.Handler {
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		want := token()
		if want == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	})
}
