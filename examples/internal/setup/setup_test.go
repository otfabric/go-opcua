// SPDX-License-Identifier: MIT

package setup

import (
	"context"
	"errors"
	"flag"
	"os"
	"testing"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// start starts a server with the flags and returns its URL.
func start(t *testing.T, args ...string) string {
	t.Helper()
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	f := ServerFlags(fs)
	if err := fs.Parse(append(args, "-port", "0")); err != nil {
		t.Fatal(err)
	}
	srv, err := f.New(
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(func(user, password string) error {
			if user == "operator" && password == "secret" {
				return nil
			}
			return ua.StatusBadUserAccessDenied
		}))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	cleanup.Register(t, func() { _ = srv.Close() })
	return srv.URLs()[0]
}

func connect(t *testing.T, args ...string) error {
	t.Helper()
	fs := flag.NewFlagSet("client", flag.ContinueOnError)
	f := ClientFlags(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	c, err := f.Connect(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close(ctx) }()
	_, err = c.ReadValue(ctx, ua.MustParseNodeID("i=2258"))
	return err
}

func TestSecure(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := CreatePKI("pki", "localhost"); err != nil {
		t.Fatal(err)
	}
	url := start(t)
	t.Setenv("OPCUA_PASSWORD", "secret")
	for _, args := range [][]string{
		nil,
		{"-policy", "Basic256Sha256"},
		{"-user", "operator"},
	} {
		if err := connect(t, append(args, "-endpoint", url)...); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
	for _, args := range [][]string{
		{"-mode", "None"},
		{"-insecure"},                // the server has no such endpoint
		{"-trust", "pki/client.pem"}, // not the certificate of the server
		{"-cert", "pki/none.pem"},    // no file
		{"-user", "nobody"},          // the server refuses the user
		{"-policy", "Basic128Rsa15"}, // obsolete, and not offered
		{"-endpoint", "opc.tcp://localhost:1"},
	} {
		if err := connect(t, append([]string{"-endpoint", url}, args...)...); err == nil {
			t.Errorf("%v: connected", args)
		}
	}
	if err := connect(t, "-endpoint", url, "-cert", "pki/none.pem"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no certificate: %v", err)
	}
}

func TestInsecure(t *testing.T) {
	t.Chdir(t.TempDir())
	url := start(t, "-insecure")
	if err := connect(t, "-endpoint", url, "-insecure"); err != nil {
		t.Error(err)
	}
}
