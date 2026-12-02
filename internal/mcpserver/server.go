// Package mcpserver exposes the gateway as MCP tools. The tools never see a host, user or password:
// they name an environment and a source, and the gateway does the rest.
package mcpserver

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/augusto/datasource-proxy/internal/gateway"
	"github.com/augusto/datasource-proxy/internal/policy"
	"github.com/augusto/datasource-proxy/internal/source"
	"github.com/augusto/datasource-proxy/internal/unlock"
)

const instructions = `datasource-proxy gives access to the datasources the user configured.
Start with list_environments, then describe_environment to see each source's tables and how to use them.
Every call names an environment and a source. Anything outside the configured scope is denied by design:
do not try to work around a denial, tell the user which permission is missing instead.
Writes need a source in write mode and a 2FA unlock of the environment, valid for one hour. When a write
needs an unlock, the proxy asks the user for the code itself when the client supports it; if the write still
comes back denied, ask the user to run "! dsp unlock '<environment>' <code>" themselves.
Never ask the user for a 2FA code and never type one.
MongoDB tools take filters, projections, sorts, pipelines and documents as Extended JSON text, for example
{"_id": {"$oid": "..."}} or {"createdAt": {"$gte": {"$date": "2026-01-01T00:00:00Z"}}}. Operators and
stages outside a safe allow list ($where, $function, $out, $merge, ...) are denied.
Qdrant tools take filters, payloads and points as JSON text in Qdrant's own format, for example
{"must": [{"key": "country", "match": {"value": "BR"}}]}. Point ids are unsigned integers or UUIDs.`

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

type collectionInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"MongoDB source name inside the environment"`
	Collection  string `json:"collection" jsonschema:"collection in the environment scope"`
}

type findInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"MongoDB source name inside the environment"`
	Collection  string `json:"collection" jsonschema:"collection in the environment scope"`
	Filter      string `json:"filter,omitempty" jsonschema:"query filter as an Extended JSON object; empty matches every document"`
	Projection  string `json:"projection,omitempty" jsonschema:"optional projection as an Extended JSON object"`
	Sort        string `json:"sort,omitempty" jsonschema:"optional sort as an Extended JSON object, e.g. {\"createdAt\": -1}"`
	Skip        int    `json:"skip,omitempty" jsonschema:"optional number of documents to skip"`
	MaxRows     int    `json:"max_rows,omitempty" jsonschema:"optional cap on returned documents (server cap is 1000)"`
}

type aggregateInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"MongoDB source name inside the environment"`
	Collection  string `json:"collection" jsonschema:"collection in the environment scope"`
	Pipeline    string `json:"pipeline" jsonschema:"aggregation pipeline as an Extended JSON array; $lookup, $unionWith and $graphLookup only reach collections in scope"`
	MaxRows     int    `json:"max_rows,omitempty" jsonschema:"optional cap on returned documents (server cap is 1000)"`
}

type countInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"MongoDB source name inside the environment"`
	Collection  string `json:"collection" jsonschema:"collection in the environment scope"`
	Filter      string `json:"filter,omitempty" jsonschema:"query filter as an Extended JSON object; empty counts every document"`
}

type insertInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"MongoDB source in write mode inside the environment"`
	Collection  string `json:"collection" jsonschema:"collection in the environment scope"`
	Documents   string `json:"documents" jsonschema:"documents to insert as an Extended JSON array, at most the environment cap"`
}

type updateInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"MongoDB source in write mode inside the environment"`
	Collection  string `json:"collection" jsonschema:"collection in the environment scope"`
	Filter      string `json:"filter" jsonschema:"non-empty query filter as an Extended JSON object"`
	Update      string `json:"update" jsonschema:"update operators as an Extended JSON object, e.g. {\"$set\": {\"status\": \"done\"}}"`
}

type deleteInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"MongoDB source in write mode inside the environment"`
	Collection  string `json:"collection" jsonschema:"collection in the environment scope"`
	Filter      string `json:"filter" jsonschema:"non-empty query filter as an Extended JSON object"`
}

type qdrantReadInput struct {
	Filter         string   `json:"filter,omitempty" jsonschema:"optional Qdrant filter as a JSON object"`
	PayloadFields  []string `json:"payload_fields,omitempty" jsonschema:"optional payload fields to return; empty returns the whole payload"`
	ExcludePayload bool     `json:"exclude_payload,omitempty" jsonschema:"return no payload at all"`
	WithVector     bool     `json:"with_vector,omitempty" jsonschema:"also return the vectors (large)"`
	MaxRows        int      `json:"max_rows,omitempty" jsonschema:"optional cap on returned points (server cap is 1000)"`
}

func (in qdrantReadInput) options() gateway.QdrantReadOptions {
	return gateway.QdrantReadOptions{Filter: in.Filter, PayloadFields: in.PayloadFields, NoPayload: in.ExcludePayload, WithVector: in.WithVector, MaxRows: in.MaxRows}
}

type qdrantCollectionInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"Qdrant source name inside the environment"`
	Collection  string `json:"collection" jsonschema:"collection in the environment scope"`
}

type qdrantScrollInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"Qdrant source name inside the environment"`
	Collection  string `json:"collection" jsonschema:"collection in the environment scope"`
	Offset      string `json:"offset,omitempty" jsonschema:"next_offset of the previous page"`
	qdrantReadInput
}

type qdrantQueryInput struct {
	Environment    string    `json:"environment" jsonschema:"environment name, from list_environments"`
	Source         string    `json:"source" jsonschema:"Qdrant source name inside the environment"`
	Collection     string    `json:"collection" jsonschema:"collection in the environment scope"`
	Vector         []float64 `json:"vector,omitempty" jsonschema:"query vector; give this or point_id"`
	PointID        string    `json:"point_id,omitempty" jsonschema:"id of a stored point whose vector is the query; give this or vector"`
	Using          string    `json:"using,omitempty" jsonschema:"named vector to search, when the collection has several"`
	ScoreThreshold float64   `json:"score_threshold,omitempty" jsonschema:"optional minimum score"`
	qdrantReadInput
}

type qdrantCountInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"Qdrant source name inside the environment"`
	Collection  string `json:"collection" jsonschema:"collection in the environment scope"`
	Filter      string `json:"filter,omitempty" jsonschema:"optional Qdrant filter as a JSON object"`
}

type qdrantUpsertInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"Qdrant source in write mode inside the environment"`
	Collection  string `json:"collection" jsonschema:"collection in the environment scope"`
	Points      string `json:"points" jsonschema:"JSON array of points {id, vector, payload}, at most the environment cap"`
}

type qdrantSetPayloadInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"Qdrant source in write mode inside the environment"`
	Collection  string `json:"collection" jsonschema:"collection in the environment scope"`
	Filter      string `json:"filter" jsonschema:"Qdrant filter with at least one condition, as a JSON object"`
	Payload     string `json:"payload" jsonschema:"payload fields to set, as a JSON object"`
}

type qdrantDeleteInput struct {
	Environment string `json:"environment" jsonschema:"environment name, from list_environments"`
	Source      string `json:"source" jsonschema:"Qdrant source in write mode inside the environment"`
	Collection  string `json:"collection" jsonschema:"collection in the environment scope"`
	Filter      string `json:"filter" jsonschema:"Qdrant filter with at least one condition, as a JSON object; use has_id to delete by id"`
}

type countOutput struct {
	Count int64 `json:"count"`
}

type collectionsOutput struct {
	Collections []string `json:"collections"`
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

// Unlocker opens a write session from a 2FA code the user typed.
type Unlocker interface {
	Unlock(ctx context.Context, environment, code string) (unlock.Session, error)
}

// NewServer builds the MCP server over the gateway. A write that finds its environment locked asks the
// user for the 2FA code through the client (an MCP elicitation) and, once unlocked, runs again; the
// code goes from the user to the proxy and never through the model.
func NewServer(g *gateway.Gateway, u Unlocker, version string) *mcp.Server {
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
		func(ctx context.Context, req *mcp.CallToolRequest, in executeInput) (*mcp.CallToolResult, executeOutput, error) {
			affected, err := unlockAndRetry(ctx, req, u, func() (int64, error) { return g.MySQLExecute(ctx, in.Environment, in.Source, in.SQL) })
			return nil, executeOutput{AffectedRows: affected}, err
		})

	addMongoTools(s, g, u)
	addQdrantTools(s, g, u)
	return s
}

func addQdrantTools(s *mcp.Server, g *gateway.Gateway, u Unlocker) {
	mcp.AddTool(s, &mcp.Tool{Name: "qdrant_list_collections", Description: "List the collections a Qdrant source exposes in the environment."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in sourceInput) (*mcp.CallToolResult, collectionsOutput, error) {
			names, err := g.QdrantListCollections(ctx, in.Environment, in.Source)
			if names == nil {
				names = []string{}
			}
			return nil, collectionsOutput{Collections: names}, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "qdrant_describe_collection", Description: "Show one collection in scope: point count, vector configuration (names, sizes, distance) and payload indexes."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in qdrantCollectionInput) (*mcp.CallToolResult, map[string]any, error) {
			info, err := g.QdrantDescribeCollection(ctx, in.Environment, in.Source, in.Collection)
			return nil, info, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "qdrant_scroll", Description: "Page through the points of a collection in scope that match a filter. Pass next_offset back as offset for the next page. Capped at 1000 points and 1 MB."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in qdrantScrollInput) (*mcp.CallToolResult, *source.Points, error) {
			res, err := g.QdrantScroll(ctx, in.Environment, in.Source, in.Collection, in.Offset, in.options())
			return nil, res, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "qdrant_query", Description: "Find the nearest points to a vector, or to a stored point, in a collection in scope, with an optional filter. Capped at 1000 points and 1 MB."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in qdrantQueryInput) (*mcp.CallToolResult, *source.Points, error) {
			res, err := g.QdrantQuery(ctx, in.Environment, in.Source, in.Collection, in.Vector, in.PointID, in.Using, in.ScoreThreshold, in.options())
			return nil, res, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "qdrant_count", Description: "Count the points of a collection in scope that match a filter, exactly."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in qdrantCountInput) (*mcp.CallToolResult, countOutput, error) {
			n, err := g.QdrantCount(ctx, in.Environment, in.Source, in.Collection, in.Filter)
			return nil, countOutput{Count: n}, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "qdrant_upsert", Description: "Write points into a collection of a Qdrant source in write mode; a point with an existing id is replaced. Needs the environment unlocked by the user's 2FA (one hour); at most the environment's cap of points per call."},
		func(ctx context.Context, req *mcp.CallToolRequest, in qdrantUpsertInput) (*mcp.CallToolResult, executeOutput, error) {
			n, err := unlockAndRetry(ctx, req, u, func() (int64, error) { return g.QdrantUpsert(ctx, in.Environment, in.Source, in.Collection, in.Points) })
			return nil, executeOutput{AffectedRows: n}, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "qdrant_set_payload", Description: "Set payload fields on the points a filter matches, on a source in write mode. Needs the 2FA unlock. If the filter matches more points than the environment's cap, nothing is written."},
		func(ctx context.Context, req *mcp.CallToolRequest, in qdrantSetPayloadInput) (*mcp.CallToolResult, executeOutput, error) {
			n, err := unlockAndRetry(ctx, req, u, func() (int64, error) {
				return g.QdrantSetPayload(ctx, in.Environment, in.Source, in.Collection, in.Filter, in.Payload)
			})
			return nil, executeOutput{AffectedRows: n}, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "qdrant_delete", Description: "Delete the points a filter matches, on a source in write mode. Needs the 2FA unlock. If the filter matches more points than the environment's cap, nothing is deleted."},
		func(ctx context.Context, req *mcp.CallToolRequest, in qdrantDeleteInput) (*mcp.CallToolResult, executeOutput, error) {
			n, err := unlockAndRetry(ctx, req, u, func() (int64, error) { return g.QdrantDelete(ctx, in.Environment, in.Source, in.Collection, in.Filter) })
			return nil, executeOutput{AffectedRows: n}, err
		})
}

func addMongoTools(s *mcp.Server, g *gateway.Gateway, u Unlocker) {
	mcp.AddTool(s, &mcp.Tool{Name: "mongodb_list_collections", Description: "List the collections a MongoDB source exposes in the environment."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in sourceInput) (*mcp.CallToolResult, collectionsOutput, error) {
			names, err := g.MongoListCollections(ctx, in.Environment, in.Source)
			if names == nil {
				names = []string{}
			}
			return nil, collectionsOutput{Collections: names}, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "mongodb_describe_collection", Description: fmt.Sprintf("Infer the fields of one collection in scope from a random sample of %d documents: each field path with its types and how many sampled documents had it.", gateway.SampleSize)},
		func(ctx context.Context, _ *mcp.CallToolRequest, in collectionInput) (*mcp.CallToolResult, *gateway.CollectionView, error) {
			view, err := g.MongoDescribeCollection(ctx, in.Environment, in.Source, in.Collection)
			return nil, view, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "mongodb_find", Description: "Run one find on a collection in scope. Only allow-listed query operators pass ($where and JavaScript are denied). Results are capped at 1000 documents and 1 MB, in relaxed Extended JSON."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in findInput) (*mcp.CallToolResult, *source.Documents, error) {
			res, err := g.MongoFind(ctx, in.Environment, in.Source, in.Collection, in.Filter, in.Projection, in.Sort, in.Skip, in.MaxRows)
			return nil, res, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "mongodb_aggregate", Description: "Run one read-only aggregation pipeline on a collection in scope. $out, $merge, $function, $accumulator and server introspection stages are denied; joined collections must be in scope. Results are capped at 1000 documents and 1 MB."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in aggregateInput) (*mcp.CallToolResult, *source.Documents, error) {
			res, err := g.MongoAggregate(ctx, in.Environment, in.Source, in.Collection, in.Pipeline, in.MaxRows)
			return nil, res, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "mongodb_count", Description: "Count the documents of a collection in scope that match a filter."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in countInput) (*mcp.CallToolResult, countOutput, error) {
			n, err := g.MongoCount(ctx, in.Environment, in.Source, in.Collection, in.Filter)
			return nil, countOutput{Count: n}, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "mongodb_insert", Description: "Insert documents into a collection of a MongoDB source in write mode. Needs the environment unlocked by the user's 2FA (one hour); at most the environment's cap of documents per call."},
		func(ctx context.Context, req *mcp.CallToolRequest, in insertInput) (*mcp.CallToolResult, executeOutput, error) {
			n, err := unlockAndRetry(ctx, req, u, func() (int64, error) {
				return g.MongoInsert(ctx, in.Environment, in.Source, in.Collection, in.Documents)
			})
			return nil, executeOutput{AffectedRows: n}, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "mongodb_update", Description: "Apply field update operators ($set, $unset, $inc, $push, ...) to the documents a non-empty filter matches, on a source in write mode. Needs the 2FA unlock. If the filter matches more documents than the environment's cap, nothing is written. Replacements, pipeline updates and upserts are denied."},
		func(ctx context.Context, req *mcp.CallToolRequest, in updateInput) (*mcp.CallToolResult, executeOutput, error) {
			n, err := unlockAndRetry(ctx, req, u, func() (int64, error) {
				return g.MongoUpdate(ctx, in.Environment, in.Source, in.Collection, in.Filter, in.Update)
			})
			return nil, executeOutput{AffectedRows: n}, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "mongodb_delete", Description: "Delete the documents a non-empty filter matches, on a source in write mode. Needs the 2FA unlock. If the filter matches more documents than the environment's cap, nothing is deleted."},
		func(ctx context.Context, req *mcp.CallToolRequest, in deleteInput) (*mcp.CallToolResult, executeOutput, error) {
			n, err := unlockAndRetry(ctx, req, u, func() (int64, error) { return g.MongoDelete(ctx, in.Environment, in.Source, in.Collection, in.Filter) })
			return nil, executeOutput{AffectedRows: n}, err
		})
}

// unlockAndRetry runs a write; if the environment is locked and the client can ask the user, it asks
// for the 2FA code, unlocks and runs the write once more. Without elicitation, or when the user
// declines, the denial goes back as is and carries the command to unlock by hand.
func unlockAndRetry(ctx context.Context, req *mcp.CallToolRequest, u Unlocker, write func() (int64, error)) (int64, error) {
	n, err := write()
	var locked *gateway.LockedError
	if !errors.As(err, &locked) || u == nil || req == nil || req.Session == nil {
		return n, err
	}
	if p := req.Session.InitializeParams(); p == nil || p.Capabilities == nil || p.Capabilities.Elicitation == nil {
		return n, err
	}
	askCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	res, askErr := req.Session.Elicit(askCtx, &mcp.ElicitParams{
		Mode: "form",
		Message: fmt.Sprintf("A escrita no ambiente %s está travada. Digite o código do seu autenticador para liberar por 1 hora. "+
			"O código vai direto para o datasource-proxy, sem passar pela LLM.", locked.Environment),
		RequestedSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"code": map[string]any{"type": "string", "title": "Código do 2FA", "description": "6 dígitos", "minLength": 6, "maxLength": 6, "pattern": "^[0-9]{6}$"},
			},
			"required": []string{"code"},
		},
	})
	if askErr != nil || res.Action != "accept" {
		return n, err
	}
	code, _ := res.Content["code"].(string)
	if _, unlockErr := u.Unlock(ctx, locked.Environment, strings.TrimSpace(code)); unlockErr != nil {
		return n, &policy.Denied{Reason: fmt.Sprintf("the user's 2FA code was refused (%v); writes in %q stay locked. They can retry, or run `%s`", unlockErr, locked.Environment, locked.UnlockCommand())}
	}
	return write()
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
