// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"flag"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/otfabric/go-opcua/examples/internal/setup"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
)

func TestServer(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := setup.CreatePKI("pki", "localhost"); err != nil {
		t.Fatal(err)
	}
	srv, temperature, err := newServer("localhost", 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	cleanup.Register(t, func() { _ = srv.Close() })

	fs := flag.NewFlagSet("client", flag.ContinueOnError)
	f := setup.ClientFlags(fs)
	if err := fs.Parse([]string{"-endpoint", srv.URLs()[0]}); err != nil {
		t.Fatal(err)
	}
	c, err := f.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close(ctx) }()

	setValue(srv, temperature, 30.0)
	ns, err := c.FindNamespace(ctx, "urn:example:quickstart")
	if err != nil {
		t.Fatal(err)
	}
	n, err := c.NodeFromPathInNamespace(ctx, ns, "Temperature")
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.ReadValue(ctx, n.ID)
	if err != nil || v.Value.Value() != 30.0 {
		t.Fatalf("%v, %v", v, err)
	}
}

// The quick start of the README is these programs.
func TestReadme(t *testing.T) {
	readme, err := os.ReadFile("../../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	header := regexp.MustCompile(`(?s)^// SPDX.*?\n\npackage main`)
	for _, file := range []string{"main.go", "../client/main.go"} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		// The README has the code without the comment of the package.
		code := header.ReplaceAllString(string(b), "package main")
		code = regexp.MustCompile(`(?s)\A.*?package main`).ReplaceAllString(code, "package main")
		if !strings.Contains(string(readme), "```go\n"+code+"```\n") {
			t.Errorf("%s is not the code of the README", file)
		}
	}
}
