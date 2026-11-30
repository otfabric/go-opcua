// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/examplekit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// A server that offers several security policies and modes, and more than one
// kind of user. There is one endpoint for each policy and mode; a client takes the
// best one it supports. The obsolete policies Basic128Rsa15 and Basic256 are for
// old clients only (docs/security.md).
func ExampleEnableSecurity() {
	plant := examplekit.New(
		server.EnableSecurity(ua.SecurityPolicyURIAes128Sha256RsaOaep, ua.MessageSecurityModeSignAndEncrypt),
		server.EnableSecurity(ua.SecurityPolicyURIAes256Sha256RsaPss, ua.MessageSecurityModeSign),
		server.EnableSecurity(ua.SecurityPolicyURIAes256Sha256RsaPss, ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(func(user, password string) error {
			return ua.StatusBadUserAccessDenied // see opcua.ExampleAuthUsername
		}),
	).Start()
	defer plant.Close()

	endpoints, err := opcua.GetEndpoints(context.Background(), plant.URL())
	if err != nil {
		log.Fatal(err)
	}
	// The policies, with that of the plant, Basic256Sha256, and the number of kinds of users.
	for _, e := range endpoints {
		fmt.Println(strings.TrimPrefix(e.SecurityPolicyURI, ua.SecurityPolicyURIPrefix), e.SecurityMode, len(e.UserIdentityTokens))
	}
	// Unordered output:
	// Basic256Sha256 MessageSecurityModeSignAndEncrypt 2
	// Aes128_Sha256_RsaOaep MessageSecurityModeSignAndEncrypt 2
	// Aes256_Sha256_RsaPss MessageSecurityModeSign 2
	// Aes256_Sha256_RsaPss MessageSecurityModeSignAndEncrypt 2
}
