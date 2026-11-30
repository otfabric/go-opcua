// SPDX-License-Identifier: MIT

// Example pki creates the certificates of the other examples: an application
// certificate and key for a client and for a server, self-signed, in the
// directory pki. Each side trusts the certificate of the other one. Files that
// exist are kept.
//
//	go run ./examples/pki
package main

import (
	"flag"
	"fmt"
	"log"

	"github.com/otfabric/go-opcua/examples/internal/setup"
)

func main() {
	dir := flag.String("dir", "pki", "directory of the files")
	host := flag.String("host", "localhost", "host name of the server")
	flag.Parse()
	if err := setup.CreatePKI(*dir, *host); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s has client.pem, client-key.pem, server.pem and server-key.pem.\n", *dir)
	fmt.Println("On two machines, copy server.pem to the client and client.pem to the server, and leave the keys where they are.")
}
