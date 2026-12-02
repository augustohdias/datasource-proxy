// Command dsp runs the datasource-proxy: the local admin interface and the MCP endpoint, both on
// localhost only.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/augusto/datasource-proxy/internal/browser"
	"github.com/augusto/datasource-proxy/internal/gateway"
	"github.com/augusto/datasource-proxy/internal/mcpserver"
	"github.com/augusto/datasource-proxy/internal/source"
	"github.com/augusto/datasource-proxy/internal/store"
	"github.com/augusto/datasource-proxy/internal/unlock"
	"github.com/augusto/datasource-proxy/internal/vault"
	"github.com/augusto/datasource-proxy/internal/web"
)

const version = "0.1.0"

const mcpTokenKey = "mcp_token"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		if err := serve(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
	case "unlock":
		if err := cliUnlock(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "dsp:", err)
			os.Exit(1)
		}
	case "lock":
		if err := cliLock(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "dsp:", err)
			os.Exit(1)
		}
	case "status":
		if err := cliStatus(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "dsp:", err)
			os.Exit(1)
		}
	case "version":
		fmt.Println(version)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: dsp <command>

commands:
  serve                        run the admin interface and the MCP endpoint
  unlock <environment> <code>  open a one hour write session with a 2FA code
  lock <environment>           close the environment's write session now
  status                       list the open write sessions
  version                      print the version

unlock, lock and status take --addr (default 127.0.0.1:7878).`)
}

func defaultDataDir() string {
	if dir := os.Getenv("XDG_DATA_HOME"); dir != "" {
		return filepath.Join(dir, "datasource-proxy")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "share", "datasource-proxy")
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:7878", "address to listen on (loopback only)")
	dataDir := fs.String("data", defaultDataDir(), "directory for the configuration database")
	openBrowser := fs.Bool("open-unlock", true, "open the unlock page in the browser when a write finds its environment locked")
	_ = fs.Parse(args)

	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("refusing to listen on %s: only loopback addresses are allowed", *listen)
	}

	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		return err
	}
	v, err := vault.Open()
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(*dataDir, "dsp.db"), v)
	if err != nil {
		return err
	}
	defer st.Close()

	token, err := mcpToken(st)
	if err != nil {
		return err
	}

	sessions := unlock.New(st)
	mysqlPool := source.NewMySQLPool(st)
	mongoPool := source.NewMongoPool(st)
	qdrantPool := source.NewQdrantPool(st)
	gw, err := gateway.New(st, mysqlPool, mongoPool, qdrantPool, sessions)
	if err != nil {
		return err
	}
	if *openBrowser {
		opener := browser.NewOpener(time.Minute)
		gw.OpenUnlock = func(env string) bool {
			return opener.Open(env, "http://"+*listen+"/unlock?env="+url.QueryEscape(env))
		}
	}

	mcpURL := "http://" + *listen + "/mcp"
	ui, err := web.New(st, sessions, web.Hooks{
		ConnectionChanged: func(id int64) {
			mysqlPool.Forget(id)
			mongoPool.Forget(id)
			qdrantPool.Forget(id)
		},
		TestConnection: func(ctx context.Context, c store.Connection) error {
			switch c.Kind {
			case store.KindMySQL:
				mysqlPool.Forget(c.ID)
				return mysqlPool.Ping(ctx, c)
			case store.KindMongoDB:
				mongoPool.Forget(c.ID)
				return mongoPool.Ping(ctx, c)
			case store.KindQdrant:
				qdrantPool.Forget(c.ID)
				return qdrantPool.Ping(ctx, c)
			}
			return errors.New("tipo de conexão desconhecido")
		},
		ListObjects: func(ctx context.Context, c store.Connection) ([]string, error) {
			switch c.Kind {
			case store.KindMySQL:
				return mysqlPool.ListTables(ctx, c)
			case store.KindMongoDB:
				return mongoPool.ListCollections(ctx, c)
			case store.KindQdrant:
				return qdrantPool.ListCollections(ctx, c)
			}
			return nil, errors.New("tipo de conexão desconhecido")
		},
		MCPToken: token.get,
		MCPURL:   mcpURL,
	})
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp", mcpserver.Handler(mcpserver.NewServer(gw, version), token.get))
	mux.Handle("/", ui.Handler())

	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()

	log.Printf("datasource-proxy %s: admin http://%s  ·  MCP %s", version, *listen, mcpURL)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type tokenHolder struct {
	mu    sync.RWMutex
	value string
}

func (t *tokenHolder) get() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.value
}

// mcpToken loads the bearer token the MCP client sends, creating it on first start.
func mcpToken(st *store.Store) (*tokenHolder, error) {
	ctx := context.Background()
	value, err := st.SealedSetting(ctx, mcpTokenKey)
	if errors.Is(err, store.ErrNotFound) {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		value = []byte(base64.RawURLEncoding.EncodeToString(b))
		if err := st.SetSealedSetting(ctx, mcpTokenKey, value); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return &tokenHolder{value: string(value)}, nil
}
