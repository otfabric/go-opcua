// SPDX-License-Identifier: MIT

package sks_test

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/examplekit"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/sks"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// A Security Key Service in a server, and a publisher or subscriber that pulls the
// keys of a SecurityGroup from it over an encrypted channel. The source is given to
// the PubSub runtime with pubsub.WithKeySource.
func ExampleNewKeySource() {
	keys := security.NewKeyService() // OpenKeyService keeps the SecurityGroups (package sksstore)
	if err := keys.AddSecurityGroup(security.SecurityGroupConfig{
		SecurityGroupID:   "plant",
		SecurityPolicyURI: security.Aes256CTR().URI(),
		KeyLifetime:       time.Hour,
		MaxFutureKeyCount: 2, MaxPastKeyCount: 1,
	}); err != nil {
		log.Fatal(err)
	}
	plant := examplekit.New(
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(func(user, password string) error {
			if user != "publisher" || password != "correct horse" {
				return ua.StatusBadUserAccessDenied
			}
			return nil
		}),
	)
	service, err := plant.Server.EnableSecurityKeyService(keys) // users get keys, anonymous clients do not
	if err != nil {
		log.Fatal(err)
	}
	defer service.Close()
	plant.Start()
	defer plant.Close()
	ctx := context.Background()

	source, err := sks.NewKeySource(ctx, sks.Config{
		SecurityGroupID: "plant",
		Client:          plant.Connect(opcua.AuthUsername("publisher", "correct horse")),
	})
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = source.Close() }()

	got, err := source.CurrentKeys()
	if err != nil {
		log.Fatal(err)
	}
	local, err := keys.KeySource("plant")
	if err != nil {
		log.Fatal(err)
	}
	want, err := local.CurrentKeys()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(got.TokenID == want.TokenID, bytes.Equal(got.EncryptingKey, want.EncryptingKey))
	// Output: true true
}
