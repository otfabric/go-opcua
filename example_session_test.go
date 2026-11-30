// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"fmt"
	"log"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/examplekit"
)

// A session moves from one SecureChannel to another: the second client opens a
// channel with Dial, which creates no session, and activates the one the first
// client gave up. The server accepts it from the same application and user only.
func ExampleClient_DetachSession() {
	plant := examplekit.New().Start()
	defer plant.Close()
	ctx := context.Background()

	first := plant.Connect()
	session, err := first.DetachSession(ctx)
	if err != nil {
		log.Fatal(err)
	}

	second, err := opcua.NewClient(plant.URL(), plant.Options()...)
	if err != nil {
		log.Fatal(err)
	}
	if err := second.Dial(ctx); err != nil {
		log.Fatal(err)
	}
	defer func() { _ = second.Close(ctx) }()
	if err := second.ActivateSession(ctx, session); err != nil {
		log.Fatal(err)
	}

	// The session is that of the second client now.
	v, err := second.ReadValue(ctx, plant.ID("Temperature"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(v.Value.Value(), second.Session() == session, first.Session() == nil)
	// Output: 21.5 true true
}
