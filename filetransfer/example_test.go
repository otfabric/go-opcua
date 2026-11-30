// SPDX-License-Identifier: MIT

package filetransfer_test

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/otfabric/go-opcua/filetransfer"
	"github.com/otfabric/go-opcua/internal/testutil/examplekit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// A file of a server that its clients read, and some of them write.
func Example() {
	plant := examplekit.New()
	if _, err := plant.Server.AddFile(plant.ID("Boiler"), plant.ID("Recipe"),
		&ua.QualifiedName{NamespaceIndex: plant.NS.ID(), Name: "Recipe"},
		server.FileConfig{
			Backend:  server.NewMemoryFile([]byte("60 degrees")), // server.NewOSFile for one on disk
			Writable: true,
			Authorize: func(_ context.Context, caller *server.MethodCaller, mode ua.OpenFileMode) ua.StatusCode {
				_, anonymous := caller.Identity.(*ua.AnonymousIdentityToken)
				if anonymous && mode&ua.OpenFileModeWrite != 0 {
					return ua.StatusBadUserAccessDenied
				}
				return ua.StatusOK
			},
		}); err != nil {
		log.Fatal(err)
	}
	plant.Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	recipe := filetransfer.NewObject(c, plant.ID("Recipe"))
	content, err := recipe.ReadAll(ctx, 1<<20) // at most 1 MiB
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s\n", content)
	err = recipe.WriteAll(ctx, []byte("90 degrees"))
	fmt.Println(errors.Is(err, ua.StatusBadUserAccessDenied))
	// Output:
	// 60 degrees
	// true
}
