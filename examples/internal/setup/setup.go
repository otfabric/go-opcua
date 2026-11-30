// SPDX-License-Identifier: MIT

// Package setup has what the example programs share: the flags and the options
// of a secured connection. The programs of examples/quickstart show the same
// calls without it.
package setup

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// insecureUsage says what the flag gives up.
const insecureUsage = "connect without security: messages are neither signed nor encrypted and nobody is authenticated; for tests only"

// Client are the connection flags of a client.
type Client struct {
	Endpoint string

	policy, mode     string
	cert, key, trust string
	user             string
	insecure, debug  bool
}

// ClientFlags defines the connection flags; flag.Parse sets them.
func ClientFlags(fs *flag.FlagSet) *Client {
	c := &Client{}
	fs.StringVar(&c.Endpoint, "endpoint", "opc.tcp://localhost:4840", "URL of the server")
	fs.StringVar(&c.policy, "policy", "", "SecurityPolicy, for example Basic256Sha256 (default: the best one both sides have)")
	fs.StringVar(&c.mode, "mode", "SignAndEncrypt", "MessageSecurityMode: SignAndEncrypt or Sign")
	fs.StringVar(&c.cert, "cert", "pki/client.pem", "certificate of the client (examples/pki creates it)")
	fs.StringVar(&c.key, "key", "pki/client-key.pem", "private key of the client")
	fs.StringVar(&c.trust, "trust", "pki/server.pem", "certificate of the server, or of its CA")
	fs.StringVar(&c.user, "user", "", "user name; the password comes from OPCUA_PASSWORD or the terminal (default: anonymous)")
	fs.BoolVar(&c.insecure, "insecure", false, insecureUsage)
	fs.BoolVar(&c.debug, "debug", false, "log at level debug")
	return c
}

// Options asks the server for its endpoints and returns the options of a client
// for the best one that matches the flags.
func (c *Client) Options(ctx context.Context) ([]opcua.Option, error) {
	level := slog.LevelWarn
	if c.debug {
		level = slog.LevelDebug
	}
	opts := []opcua.Option{opcua.WithLogger(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))}

	token := ua.UserTokenTypeAnonymous
	if c.user != "" {
		password, err := readPassword()
		if err != nil {
			return nil, err
		}
		token = ua.UserTokenTypeUserName
		opts = append(opts, opcua.AuthUsername(c.user, password))
	}
	endpoints, err := opcua.GetEndpoints(ctx, c.Endpoint)
	if err != nil {
		return nil, err
	}
	if c.insecure {
		ep, err := opcua.SelectEndpoint(endpoints, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, nil)
		if err != nil {
			return nil, fmt.Errorf("the server has no endpoint without security: %w", err)
		}
		return append(opts, opcua.SecurityFromEndpoint(ep, token), opcua.InsecureNoSecurity()), nil
	}

	mode := ua.MessageSecurityModeFromString(c.mode)
	if mode != ua.MessageSecurityModeSign && mode != ua.MessageSecurityModeSignAndEncrypt {
		return nil, fmt.Errorf("-mode %s: want SignAndEncrypt or Sign", c.mode)
	}
	own, err := ReadCertificate(c.cert)
	if err != nil {
		return nil, err
	}
	peer, err := ReadCertificate(c.trust)
	if err != nil {
		return nil, err
	}
	ep, err := opcua.SelectEndpoint(endpoints, c.policy, mode, own.Raw)
	if err != nil {
		return nil, err
	}
	return append(opts,
		opcua.SecurityFromEndpoint(ep, token),
		opcua.CertificateFile(c.cert),
		opcua.PrivateKeyFile(c.key),
		opcua.TrustedCertificates(peer),
	), nil
}

// Connect returns a connected client; more are options of the example.
func (c *Client) Connect(ctx context.Context, more ...opcua.Option) (*opcua.Client, error) {
	opts, err := c.Options(ctx)
	if err != nil {
		return nil, err
	}
	cl, err := opcua.NewClient(c.Endpoint, append(opts, more...)...)
	if err != nil {
		return nil, err
	}
	if err := cl.Connect(ctx); err != nil {
		return nil, err
	}
	return cl, nil
}

// MustConnect is Connect for a main function: it exits on an error.
func (c *Client) MustConnect(ctx context.Context, more ...opcua.Option) *opcua.Client {
	cl, err := c.Connect(ctx, more...)
	if err != nil {
		log.Fatal(err)
	}
	return cl
}

// Server are the flags of a server.
type Server struct {
	host             string
	port             int
	cert, key, trust string
	insecure, debug  bool
}

// ServerFlags defines the flags of a server; flag.Parse sets them.
func ServerFlags(fs *flag.FlagSet) *Server {
	s := &Server{}
	fs.StringVar(&s.host, "host", "localhost", "host name of the endpoint")
	fs.IntVar(&s.port, "port", 4840, "TCP port of the endpoint")
	fs.StringVar(&s.cert, "cert", "pki/server.pem", "certificate of the server (examples/pki creates it)")
	fs.StringVar(&s.key, "key", "pki/server-key.pem", "private key of the server")
	fs.StringVar(&s.trust, "trust", "pki/client.pem", "certificate of the clients the server trusts; of a CA, the server needs its CRL too (docs/security.md)")
	fs.BoolVar(&s.insecure, "insecure", false, strings.Replace(insecureUsage, "connect", "add an endpoint", 1))
	fs.BoolVar(&s.debug, "debug", false, "log at level debug")
	return s
}

// Options are the options of the server: endpoints with security, and one
// without it only with -insecure.
func (s *Server) Options() ([]server.Option, error) {
	level := slog.LevelWarn
	if s.debug {
		level = slog.LevelDebug
	}
	opts := []server.Option{
		server.SetLogger(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))),
		server.EndPoint(s.host, s.port),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	}
	if s.insecure {
		log.Print("WARNING: an endpoint without security is open to everyone who reaches the port")
		return append(opts, server.InsecureNoSecurity()), nil
	}
	trusted, err := ReadCertificate(s.trust)
	if err != nil {
		return nil, err
	}
	return append(opts,
		server.WithDefaultCertificate(s.cert, s.key),
		server.WithClientCertificateTrustList(trusted.Raw),
		server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
		server.EnableSecurity(ua.SecurityPolicyURIAes256Sha256RsaPss, ua.MessageSecurityModeSignAndEncrypt),
	), nil
}

// New creates the server, not started; more are options of the example.
func (s *Server) New(more ...server.Option) (*server.Server, error) {
	opts, err := s.Options()
	if err != nil {
		return nil, err
	}
	return server.New(append(opts, more...)...)
}

// CreatePKI creates the certificates of examples/pki with the
// WithDefaultCertificate options. An application usually has that option alone.
func CreatePKI(dir, host string) error {
	if _, err := server.New(
		server.EndPoint(host, 4840),
		server.WithDefaultCertificate(filepath.Join(dir, "server.pem"), filepath.Join(dir, "server-key.pem")),
		server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	); err != nil {
		return err
	}
	_, err := opcua.NewClient("opc.tcp://"+host+":4840",
		opcua.WithDefaultCertificate(filepath.Join(dir, "client.pem"), filepath.Join(dir, "client-key.pem")),
		opcua.SecurityPolicy(ua.SecurityPolicyURIBasic256Sha256),
		opcua.SecurityMode(ua.MessageSecurityModeSignAndEncrypt),
	)
	return err
}

// ReadCertificate reads a certificate, PEM or DER encoded.
func ReadCertificate(file string) (*x509.Certificate, error) {
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: run \"go run ./examples/pki\" once, or name the file of your own", err)
	}
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(b); block != nil {
		b = block.Bytes
	}
	return uapolicy.ParseCertificate(b)
}

func readPassword() (string, error) {
	if p, ok := os.LookupEnv("OPCUA_PASSWORD"); ok {
		return p, nil
	}
	fmt.Fprint(os.Stderr, "Password: ")
	p, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return string(p), err
}
