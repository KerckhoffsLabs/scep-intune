package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

// exitCode is a subcommand's non-zero exit status, carried through cobra.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// status turns a subcommand's exit status into what its RunE returns.
func status(code int) error {
	if code == 0 {
		return nil
	}
	return exitCode(code)
}

// run parses the command line (without the program name) and runs the
// subcommand, returning the process's exit status: the subcommand's own, or 2
// for a usage error. stdout receives the bootstrap log; help and usage errors
// go to stderr.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var cfgPath string
	root := &cobra.Command{
		Use:   "step-intune",
		Short: "Connect a vanilla step-ca to Microsoft Intune",
		Long: `step-intune connects a vanilla step-ca to Microsoft Intune: run serves step-ca's
SCEP webhooks, revoke carries out Intune's revocation requests. Both read one
YAML config (docs/configuration.md).`,
		Args: cobra.NoArgs,
		// Without a subcommand there is nothing to do: a usage error, so a
		// container whose command lost its subcommand doesn't exit 0.
		RunE: func(cmd *cobra.Command, _ []string) error {
			_ = cmd.Help()
			return exitCode(2)
		},
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVarP(&cfgPath, "config", "c", "config.yaml", "path to the YAML config")
	root.AddCommand(&cobra.Command{
		Use:   "run",
		Short: "Serve step-ca's SCEP webhooks (/validate, /notify)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return status(serve(cmd.Context(), cfgPath, stdout))
		},
	}, &cobra.Command{
		Use:   "revoke",
		Short: "Revoke on step-ca the certificates Intune asks to, one batch, then exit",
		Long: `Download Intune's pending revocation requests for this CA, revoke each
certificate on step-ca with a JWK provisioner's one-time token, report the
results to Intune, and exit: 0 when every request succeeded, 1 otherwise.
Run it on a schedule (docs/revocation.md).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return status(revoke(cmd.Context(), cfgPath, stdout))
		},
	})
	root.SetArgs(args)
	root.SetOut(stderr)
	root.SetErr(stderr)
	root.CompletionOptions.DisableDefaultCmd = true

	err := root.ExecuteContext(ctx)
	var code exitCode
	switch {
	case err == nil:
		return 0
	case errors.As(err, &code):
		return int(code)
	default: // unknown subcommand or flag, stray argument
		_, _ = fmt.Fprintf(stderr, "Error: %v\nRun 'step-intune --help' for usage.\n", err)
		return 2
	}
}
