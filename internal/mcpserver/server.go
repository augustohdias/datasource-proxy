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

const instructions = `datasource-proxy gives read access to the datasources the user configured.
Start with list_environments, then describe_environment to see each source's tables and how to use them.
Every call names an environment and a source. Anything outside the configured scope is denied by design:
do not try to work around a denial, tell the user which permission is missing instead.`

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
