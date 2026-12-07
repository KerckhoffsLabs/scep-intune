package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The command line: step-intune run | revoke, each with --config (-c).
func TestCLI(t *testing.T) {
	clearEnv(t)
	for _, tc := range []struct {
		name  string
		args  []string
		code  int
		usage []string // in the help or error output
	}{
		{"help", []string{"-h"}, 0, []string{"step-intune", "run", "revoke", "--config"}},
		{"run help", []string{"run", "-h"}, 0, []string{"step-intune run", "--config", "-c,"}},
		{"revoke help", []string{"revoke", "--help"}, 0, []string{"step-intune revoke", "--config"}},
		// A container whose command lost its subcommand must not exit 0.
		{"no subcommand", nil, 2, []string{"run", "revoke"}},
		{"unknown subcommand", []string{"serve"}, 2, []string{"serve"}},
		{"unknown flag", []string{"run", "--no-such-flag"}, 2, []string{"no-such-flag"}},
		{"stray argument", []string{"run", "extra"}, 2, []string{"extra"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if code := run(t.Context(), tc.args, io.Discard, &out); code != tc.code {
				t.Errorf("exit = %d, want %d; output:\n%s", code, tc.code, out.String())
			}
			for _, want := range tc.usage {
				if !strings.Contains(out.String(), want) {
					t.Errorf("output lacks %q:\n%s", want, out.String())
				}
			}
		})
	}
}

// -c is --config, for both subcommands; the default is config.yaml.
func TestCLIConfigFlag(t *testing.T) {
	clearEnv(t)
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfg, []byte("intune: {tenant_id: t, client_id: c, client_secret: s}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"run", "revoke"} {
		var out bytes.Buffer
		// Missing settings: exit 1 with a config error naming this file's gaps,
		// proving it was read.
		if code := run(t.Context(), []string{sub, "-c", cfg}, &out, io.Discard); code != 1 || !strings.Contains(out.String(), "missing required fields") {
			t.Errorf("%s -c: exit %d, log %s", sub, code, out.String())
		}
	}
	t.Chdir(t.TempDir()) // no config.yaml here
	var out bytes.Buffer
	if code := run(t.Context(), []string{"run"}, &out, io.Discard); code != 1 || !strings.Contains(out.String(), "config.yaml") {
		t.Errorf("default config: exit %d, log %s", code, out.String())
	}
}
