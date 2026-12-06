// Command scep-intune is a webhook bridge: it lets a vanilla step-ca SCEP
// provisioner validate enrollments against Microsoft Intune and report issuance
// results, via step-ca's SCEPCHALLENGE and NOTIFYING webhooks. Its revoke
// command carries out, on step-ca, the certificate revocations Intune requests.
package main

import (
	"context"
	"crypto/tls"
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

	"github.com/KerckhoffsLabs/scep-intune/internal/config"
	"github.com/KerckhoffsLabs/scep-intune/internal/intune"
	"github.com/KerckhoffsLabs/scep-intune/internal/tlsconf"
	"github.com/KerckhoffsLabs/scep-intune/internal/webhook"
)

// certReloadInterval is how often the TLS certificate files are checked for
// a renewal.
const certReloadInterval = time.Minute

func main() {
	// run returns instead of calling os.Exit, so deferred cleanup (closing the
	// log file) always happens.
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// run starts the bridge and blocks until it fails or a shutdown signal (or the
// cancellation of parent) drains it. args are the command-line arguments
// without the program name; stdout receives the bootstrap log and stderr the
// usage text.
func run(parent context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "revoke" {
		return runRevoke(parent, args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("scep-intune", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	cfgPath := fs.String("config", "config.yaml", "path to YAML config")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	// Bootstrap logger until config (which may redirect logs to a file) loads.
	log := slog.New(slog.NewJSONHandler(stdout, nil))

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Error("config", "err", err)
		return 1
	}

	logger, logCloser, err := cfg.Logger()
	if err != nil {
		log.Error("logging setup", "err", err)
		return 1
	}
	if logCloser != nil {
		defer func() { _ = logCloser.Close() }()
	}
	log = logger

	// config.Load has decoded the webhook secrets, and only lets one be empty
	// under webhook.allow_unsigned.
	validateKey, notifyKey := cfg.WebhookKeys()
	for endpoint, secret := range map[string][]byte{"/validate": validateKey, "/notify": notifyKey} {
		if len(secret) == 0 {
			log.Warn("webhook.allow_unsigned: requests to this endpoint are NOT authenticated, anyone can sign them (trusted network only)",
				"endpoint", endpoint)
		}
	}

	tokens, err := newTokens(cfg, log)
	if err != nil {
		log.Error("entra credential", "auth", cfg.Intune.Auth, "err", err)
		return 1
	}
	logEndpoints(parent, cfg, log)
	client := intune.New(tokens, cfg.Intune.CallerInfo, intune.Endpoints{
		GraphURL:    cfg.Intune.GraphURL,
		ResourceURL: cfg.Intune.ResourceURL,
		AppID:       cfg.Intune.AppID,
	})

	h, err := webhook.New(client, webhook.Options{
		ValidateSecret: validateKey,
		NotifySecret:   notifyKey,
		AllowUnsigned:  cfg.Webhook.AllowUnsigned,
		MaxRequestAge:  cfg.Webhook.MaxRequestAge,
		Log:            log,
	})
	if err != nil {
		log.Error("webhook handler", "err", err)
		return 1
	}

	// Explicit timeouts bound slow/abusive connections (Slowloris). WriteTimeout
	// is generous because each request fans out to Intune (and, on first call,
	// Graph discovery) before responding.
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()

	if cfg.Server.TLS.Enabled {
		if err := configureTLS(ctx, srv, h, cfg, log); err != nil {
			log.Error("tls", "err", err)
			return 1
		}
	} else if !loopback(cfg.Server.Listen) {
		log.Warn("serving plain HTTP on a non-loopback address: webhook bodies carry the device's SCEP challenge; "+
			"terminate TLS in front of the bridge on the same host or pod", "listen", cfg.Server.Listen)
	}

	// Bind before serving, so a busy port fails here and the log names the
	// address actually bound (the port of a ":0" listen included).
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Server.Listen)
	if err != nil {
		log.Error("server failed to start", "err", err)
		return 1
	}
	log.Info("starting", "listen", cfg.Server.Listen, "addr", ln.Addr().String(), "tls", cfg.Server.TLS.Enabled,
		"mtls", cfg.Server.TLS.ClientCA != "", "auth", cfg.Intune.Auth)
	serveErr := make(chan error, 1)
	go func() {
		if cfg.Server.TLS.Enabled {
			serveErr <- srv.ServeTLS(ln, "", "") // certificate comes from TLSConfig.GetCertificate
		} else {
			serveErr <- srv.Serve(ln)
		}
	}()

	select {
	case err := <-serveErr:
		log.Error("server failed to start", "err", err)
		return 1
	case <-ctx.Done():
		stop() // restore default signal handling: a second signal force-quits
		log.Info("shutdown signal received, draining in-flight requests")
		// The drain deadline must outlive parent, which may be what just ended.
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(parent), 25*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Error("graceful shutdown failed", "err", err)
			return 1
		}
		log.Info("shutdown complete")
	}
	return 0
}

// configureTLS sets srv's TLS configuration: minimum version, a serving
// certificate reloaded from disk while ctx lives, and, with server.tls.client_ca,
// a client certificate required on every route but /healthz.
func configureTLS(ctx context.Context, srv *http.Server, h http.Handler, cfg *config.Config, log *slog.Logger) error {
	minVersion := uint16(tls.VersionTLS13)
	if cfg.Server.TLS.MinVersion == "1.2" {
		minVersion = tls.VersionTLS12
	}
	ts, err := tlsconf.New(tlsconf.Options{
		CertFile:       cfg.Server.TLS.Cert,
		KeyFile:        cfg.Server.TLS.Key,
		MinVersion:     minVersion,
		ClientCAFile:   cfg.Server.TLS.ClientCA,
		ClientDNSNames: cfg.Server.TLS.ClientDNSNames,
		Log:            log,
	})
	if err != nil {
		return err
	}
	if srv.TLSConfig, err = ts.Config(); err != nil {
		return err
	}
	go ts.Watch(ctx, certReloadInterval)
	if cfg.Server.TLS.ClientCA != "" {
		srv.Handler = tlsconf.RequireClientCert(h, log, "/healthz")
		if len(cfg.Server.TLS.ClientDNSNames) == 0 {
			log.Warn("server.tls.client_dns_names is not set: any certificate issued by server.tls.client_ca passes mutual TLS, " +
				"including enrolled devices' when that CA issues them; set it to step-ca's DNS name")
		}
	} else {
		log.Warn("server.tls.client_ca is not set: any TLS client may connect; " +
			"requests are still authenticated by their HMAC signature")
	}
	return nil
}

// newTokens builds the Entra credential for the configured auth method.
func newTokens(cfg *config.Config, log *slog.Logger) (*intune.EntraTokens, error) {
	if env := os.Getenv("AZURE_AUTHORITY_HOST"); intune.EnvAuthorityConflicts(cfg.Intune.AuthorityHost, env) {
		log.Warn("AZURE_AUTHORITY_HOST is ignored: intune.authority_host (INTUNE_AUTHORITY_HOST) decides the Entra authority",
			"AZURE_AUTHORITY_HOST", env, "authority_host", cfg.Intune.AuthorityHost)
	}
	in := cfg.Intune
	if in.Auth == config.AuthWorkloadIdentity {
		if _, err := os.Stat(in.FederatedTokenFile); err != nil {
			// The kubelet writes the file before the container starts; its
			// absence means the pod was not mutated or the volume is missing.
			return nil, err
		}
		// The bridge's own settings win over the values the Azure workload
		// identity webhook injects; a difference is usually a leftover setting
		// that Entra will refuse, so name it.
		for _, v := range []struct{ key, env, val string }{
			{"intune.client_id", "AZURE_CLIENT_ID", in.ClientID},
			{"intune.tenant_id", "AZURE_TENANT_ID", in.TenantID},
		} {
			// GUIDs: a difference in case alone is the same value to Entra.
			if injected := os.Getenv(v.env); injected != "" && !strings.EqualFold(injected, v.val) {
				log.Warn(v.key+" differs from the injected "+v.env+"; using "+v.key, v.key, v.val, v.env, injected)
			}
		}
		log.Info("using workload identity federation", "client_id", in.ClientID, "tenant_id", in.TenantID,
			"token_file", in.FederatedTokenFile)
		return intune.NewWorkloadIdentityTokens(in.TenantID, in.ClientID, in.FederatedTokenFile, in.AuthorityHost)
	}
	return intune.NewEntraTokens(in.TenantID, in.ClientID, in.ClientSecret, in.AuthorityHost)
}

// logEndpoints logs the effective Microsoft endpoints whenever any differs
// from its default: as a warning when the Entra authority is not Microsoft's,
// since the bridge's credential is presented there.
func logEndpoints(ctx context.Context, cfg *config.Config, log *slog.Logger) {
	in := cfg.Intune
	if in.AuthorityHost == config.DefaultAuthorityHost && in.GraphURL == config.DefaultGraphURL &&
		in.ResourceURL == config.DefaultResourceURL && in.AppID == config.DefaultAppID {
		return
	}
	level := slog.LevelInfo
	msg := "using non-default Microsoft endpoints"
	if !intune.KnownMicrosoftAuthority(in.AuthorityHost) {
		level = slog.LevelWarn
		msg = "using non-default Microsoft endpoints: the Entra credential is sent to a host that is not a Microsoft authority"
	}
	log.Log(ctx, level, msg,
		"authority_host", in.AuthorityHost, "graph_url", in.GraphURL,
		"resource_url", in.ResourceURL, "app_id", in.AppID)
}

// loopback reports whether a listen address binds only a loopback interface.
func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
