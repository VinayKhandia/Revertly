package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func TestRootCommandSubcommands(t *testing.T) {
	t.Parallel()

	cmd := newRootCmd(buildInfo{
		version: "0.1.0-dev",
		commit:  "none",
		date:    "unknown",
	})

	subcommands := cmd.Commands()
	names := make([]string, 0, len(subcommands))
	for _, sub := range subcommands {
		names = append(names, sub.Name())
	}
	slices.Sort(names)

	want := []string{"daemon", "decide", "egress", "hook", "init", "log", "policy", "reconcile", "run", "verify", "version"}
	if !slices.Equal(names, want) {
		t.Fatalf("expected subcommands %v, got %v", want, names)
	}
}

func TestVersionCommand(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		info        buildInfo
		args        []string
		wantErr     bool
		wantContain []string
	}{
		{
			name: "prints default version string",
			info: buildInfo{
				version: "0.1.0-dev",
				commit:  "none",
				date:    "unknown",
			},
			args:        []string{"version"},
			wantErr:     false,
			wantContain: []string{"revertly", "0.1.0-dev", "none", "unknown"},
		},
		{
			name: "prints injected build metadata",
			info: buildInfo{
				version: "v0.2.0",
				commit:  "abc1234",
				date:    "2026-11-28T00:00:00Z",
			},
			args:        []string{"version"},
			wantErr:     false,
			wantContain: []string{"revertly", "v0.2.0", "abc1234", "2026-11-28T00:00:00Z"},
		},
		{
			name: "falls back cleanly when fields are empty",
			info: buildInfo{},
			args: []string{"version"},
			wantContain: []string{
				"revertly",
				"dev",
			},
		},
		{
			name:    "rejects positional args to version",
			info:    buildInfo{version: "0.1.0-dev"},
			args:    []string{"version", "extra"},
			wantErr: true,
		},
		{
			name:    "rejects unknown subcommand",
			info:    buildInfo{version: "0.1.0-dev"},
			args:    []string{"unknown"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer
			cmd := newRootCmd(tc.info)
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)
			cmd.SetArgs(tc.args)

			err := cmd.Execute()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for args %v, got nil (stdout=%q)", tc.args, stdout.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for args %v: %v (stderr=%q)", tc.args, err, stderr.String())
			}

			out := strings.TrimSpace(stdout.String())
			if out == "" {
				t.Fatal("expected non-empty version output")
			}
			for _, substr := range tc.wantContain {
				if !strings.Contains(out, substr) {
					t.Errorf("version output %q missing expected substring %q", out, substr)
				}
			}
		})
	}
}
