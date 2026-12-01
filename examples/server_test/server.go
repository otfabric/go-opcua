// SPDX-License-Identifier: MIT

// Server_test is a server with obsolete security policies.
//
// Deprecated: see examples/quickstart/server and server.ExampleEnableSecurity.
package main

import (
	"context"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/tls"
	"flag"
	"log"
	"log/slog"
	"os"
	"time"

	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

var (
	endpoint = flag.String("endpoint", "0.0.0.0", "OPC UA Endpoint URL")
	port     = flag.Int("port", 4840, "OPC UA Endpoint port")
	certfile = flag.String("cert", "cert.pem", "Path to certificate file")
	keyfile  = flag.String("key", "key.pem", "Path to PEM Private Key file")
	gencert  = flag.Bool("gen-cert", true, "Generate a new certificate")
	user     = flag.String("user", "", "User name accepted for username login (with -password; empty: no username login)")
	password = flag.String("password", "", "Password of -user")
)

func main() {
	var debugMode bool
	flag.BoolVar(&debugMode, "debug", false, "enable debug logging")

	flag.Parse()
	if debugMode {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})))
	}
	log.SetFlags(0)

	var opts []server.Option

	opts = append(opts,
		server.InsecureNoSecurity(),
		server.EnableSecurity("Basic128Rsa15", ua.MessageSecurityModeSign),
		server.EnableSecurity("Basic128Rsa15", ua.MessageSecurityModeSignAndEncrypt),
		server.EnableSecurity("Basic256", ua.MessageSecurityModeSign),
		server.EnableSecurity("Basic256", ua.MessageSecurityModeSignAndEncrypt),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSign),
		server.EnableSecurity("Aes128_Sha256_RsaOaep", ua.MessageSecurityModeSign),
		server.EnableSecurity("Aes128_Sha256_RsaOaep", ua.MessageSecurityModeSignAndEncrypt),
		server.EnableSecurity("Aes256_Sha256_RsaPss", ua.MessageSecurityModeSign),
		server.EnableSecurity("Aes256_Sha256_RsaPss", ua.MessageSecurityModeSignAndEncrypt),
	)

	opts = append(opts,
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		//		server.EnableAuthWithoutEncryption(), // Dangerous and not recommended, shown for illustration only
	)
	// Username login needs a validator: without one the server rejects
	// every username token. Compare in constant time; a real server checks
	// a password hash.
	if *user != "" && *password != "" {
		opts = append(opts,
			server.EnableAuthMode(ua.UserTokenTypeUserName),
			server.WithUsernameValidator(func(u, p string) error {
				userOK := subtle.ConstantTimeCompare([]byte(u), []byte(*user)) == 1
				passOK := subtle.ConstantTimeCompare([]byte(p), []byte(*password)) == 1
				if userOK && passOK {
					return nil
				}
				return ua.StatusBadUserAccessDenied
			}),
		)
	}
	hostname, err := os.Hostname()
	if err != nil {
		log.Fatalf("Error getting host name %v", err)
	}

	// not sure if a list of hostnames is better or adding endpoints to the options
	endpoints := []string{
		"localhost",
		hostname,
		*endpoint,
	}

	opts = append(opts,
		server.EndPoint(*endpoint, *port),
		server.EndPoint("localhost", *port),
		server.EndPoint(hostname, *port),
	)

	if *gencert {
		c, k, err := GenerateCert(endpoints, 4096, time.Minute*60*24*365*10)
		if err != nil {
			log.Fatalf("problem creating cert: %v", err)
		}
		err = os.WriteFile(*certfile, c, 0o644)
		if err != nil {
			log.Fatalf("problem writing cert: %v", err)
		}
		err = os.WriteFile(*keyfile, k, 0o600)
		if err != nil {
			log.Fatalf("problem writing key: %v", err)
		}

	}

	var cert []byte
	if *gencert || (*certfile != "" && *keyfile != "") {
		log.Printf("Loading cert/key from %s/%s", *certfile, *keyfile)
		c, err := tls.LoadX509KeyPair(*certfile, *keyfile)
		if err != nil {
			log.Printf("Failed to load certificate: %s", err)
		} else {
			pk, ok := c.PrivateKey.(*rsa.PrivateKey)
			if !ok {
				log.Fatalf("Invalid private key")
			}
			cert = c.Certificate[0]
			opts = append(opts, server.PrivateKey(pk), server.Certificate(cert))
		}
	}

	s, err := server.New(append([]server.Option{server.InsecureNoSecurity()}, opts...)...)
	if err != nil {
		log.Fatalf("Error creating server: %s", err)
	}

	// Create a new node namespace.  You can add namespaces before or after starting the server.
	// Start the server
	if err := s.Start(context.Background()); err != nil {
		log.Fatalf("Error starting server, exiting: %s", err)
	}
	defer func() { _ = s.Close() }()

	select {}

}
