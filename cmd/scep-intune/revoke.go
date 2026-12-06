package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/KerckhoffsLabs/scep-intune/internal/config"
	"github.com/KerckhoffsLabs/scep-intune/internal/intune"
	"github.com/KerckhoffsLabs/scep-intune/internal/revoke"
	"github.com/KerckhoffsLabs/scep-intune/internal/stepca"
)

const usage = `Usage:
  scep-intune [-config config.yaml]          serve step-ca's SCEP webhooks
  scep-intune revoke [-config config.yaml]   revoke, on step-ca, the certificates Intune asks to (one batch, then exit)

`

// runRevoke carries out one batch of Intune's revocation requests on step-ca
// and exits: 0 when every request succeeded (or there were none), 1 when a
// request failed or Intune couldn't be reached. Run it on a schedule (a
// Kubernetes CronJob); Intune sends again the requests it has no result for.
func runRevoke(parent context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scep-intune revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	cfgPath := fs.String("config", "config.yaml", "path to YAML config (intune, logging and revoke sections)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	log := slog.New(slog.NewJSONHandler(stdout, nil))
	cfg, err := config.LoadRevoke(*cfgPath)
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

	s := cfg.Revoke.StepCA
	key, err := stepca.LoadKey(s.KeyFile, s.PasswordFile)
	if err != nil {
		log.Error("provisioner key", "err", err)
		return 1
	}
	ca, err := stepca.New(stepca.Options{URL: s.URL, RootFile: s.Root, Provisioner: s.Provisioner, Key: key})
	if err != nil {
		log.Error("step-ca client", "err", err)
		return 1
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

	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("revoking", "issuer_name", cfg.Revoke.IssuerName, "max_requests", cfg.Revoke.MaxRequests,
		"stepca", s.URL, "provisioner", s.Provisioner)
	sum, err := revoke.Run(ctx, client, ca, revoke.Options{
		MaxRequests: cfg.Revoke.MaxRequests,
		IssuerName:  cfg.Revoke.IssuerName,
		Log:         log,
	})
	attrs := []any{"requests", sum.Requests, "revoked", sum.Revoked, "already_revoked", sum.AlreadyRevoked, "failed", sum.Failed}
	if err != nil {
		log.Error("revocation run failed", append(attrs, "err", err)...)
		return 1
	}
	if sum.Failed > 0 {
		log.Error("revocation run done, with failures", attrs...)
		return 1
	}
	log.Info("revocation run done", attrs...)
	return 0
}
