// Command intune-mock serves a test double of Entra ID, Graph discovery and the
// Intune ScepActions API, so step-intune can be exercised end to end without a
// Microsoft tenant. For tests and local development only. See docs/testing.md.
//
// Every flag can also be set with the environment variable MOCK_<FLAG>, with
// dashes as underscores (e.g. MOCK_BASE_URL). Flags win over the environment.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/KerckhoffsLabs/step-intune/internal/intunemock"
)

// applyEnv sets each flag from MOCK_<FLAG> (dashes as underscores) when that
// variable is set. An invalid value is an error rather than a silent fallback
// to the default.
func applyEnv(fs *flag.FlagSet, lookup func(string) (string, bool)) error {
	var errs []error
	fs.VisitAll(func(f *flag.Flag) {
		name := "MOCK_" + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if v, ok := lookup(name); ok {
			if err := f.Value.Set(v); err != nil {
				errs = append(errs, fmt.Errorf("%s=%q: %w", name, v, err))
			}
		}
	})
	return errors.Join(errs...)
}

func main() {
	// run returns instead of calling os.Exit, so deferred cleanup runs first.
	os.Exit(run(context.Background(), os.Args[1:], os.LookupEnv, os.Stdout, os.Stderr))
}

// run serves the mock until it fails or a shutdown signal (or the cancellation
// of parent) stops it. args are the command-line arguments without the program
// name, lookupEnv reads MOCK_* variables, stdout receives the log and stderr
// the usage text.
func run(parent context.Context, args []string, lookupEnv func(string) (string, bool), stdout, stderr io.Writer) int {
	log := slog.New(slog.NewJSONHandler(stdout, nil))

	fs := flag.NewFlagSet("intune-mock", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", ":8443", "address to listen on")
	cert := fs.String("cert", "", "PEM certificate (required: the Azure SDK only accepts an https authority)")
	key := fs.String("key", "", "PEM private key (required)")
	baseURL := fs.String("base-url", "", "address clients use to reach the mock, e.g. https://intune-mock:8443 (required)")
	graphScope := fs.String("graph-scope", "", "Graph token scope to accept (default <base-url>/.default)")
	intuneScope := fs.String("intune-scope", "", "Intune token scope to accept (default https://api.manage.microsoft.com/.default)")
	appID := fs.String("app-id", "", "Intune app ID answered by discovery (default Intune's real app ID)")
	clientID := fs.String("client-id", "", "only client ID the token endpoint accepts (default: any non-empty)")
	clientSecret := fs.String("client-secret", "", "only client secret the token endpoint accepts (default: any non-empty)")
	clientAssertion := fs.String("client-assertion", "", "only client assertion (federated token) the token endpoint accepts (default: any non-empty)")
	maxRecords := fs.Int("max-records", 1000, "size of the /_mock/requests log; oldest entries are dropped")

	// Environment first, flags override.
	if err := applyEnv(fs, lookupEnv); err != nil {
		log.Error("invalid environment", "err", err)
		return 2
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if *cert == "" || *key == "" || *baseURL == "" {
		log.Error("-cert, -key and -base-url are required")
		return 2
	}
	if err := intunemock.ValidateBaseURL(*baseURL); err != nil {
		log.Error("invalid -base-url", "base_url", *baseURL, "err", err)
		return 2
	}

	if *clientSecret != "" && *clientAssertion != "" {
		// Each pins one kind of credential and refuses the other: together they
		// would refuse every token request.
		log.Error("-client-secret and -client-assertion are mutually exclusive (MOCK_CLIENT_SECRET, MOCK_CLIENT_ASSERTION)")
		return 2
	}

	m := intunemock.New(intunemock.Options{
		BaseURL:         *baseURL,
		GraphScope:      *graphScope,
		IntuneScope:     *intuneScope,
		AppID:           *appID,
		ClientID:        *clientID,
		ClientSecret:    *clientSecret,
		ClientAssertion: *clientAssertion,
		MaxRecords:      *maxRecords,
	})
	logged := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Info("request", "method", r.Method, "path", r.URL.Path)
		m.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: logged, ReadHeaderTimeout: 10 * time.Second}

	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	drained := make(chan error, 1)
	go func() {
		<-ctx.Done()
		stop() // restore default signal handling: a second signal force-quits
		// The drain deadline must outlive ctx, which has just ended.
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		drained <- srv.Shutdown(shutdownCtx)
	}()

	// Bind before serving, so the log names the address actually bound (the
	// port of a ":0" listen included).
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *listen)
	if err != nil {
		log.Error("server failed", "err", err)
		return 1
	}
	log.Info("intune-mock starting: for tests only, never point a production bridge here",
		"listen", *listen, "addr", ln.Addr().String(), "config", m.String())
	if err := srv.ServeTLS(ln, *cert, *key); !errors.Is(err, http.ErrServerClosed) {
		log.Error("server failed", "err", err)
		return 1
	}
	// ServeTLS returns as soon as Shutdown begins: wait for in-flight requests
	// to finish before the process exits.
	if err := <-drained; err != nil {
		log.Error("graceful shutdown failed", "err", err)
		return 1
	}
	return 0
}
