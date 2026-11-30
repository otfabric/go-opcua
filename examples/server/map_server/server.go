// SPDX-License-Identifier: MIT

// Example map_server is a server whose data is a Go map: a simple data model that
// other parts of the application update. It also shows how to be told of the
// writes of clients, and how to tell the subscriptions that the data changed.
//
//	go run ./examples/pki
//	go run ./examples/server/map_server
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/otfabric/go-opcua/examples/internal/setup"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

func main() {
	flags := setup.ServerFlags(flag.CommandLine)
	flag.Parse()
	log.SetFlags(0)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	// The flags give the endpoints, the certificates and the users (examples/internal/setup).
	// When the server is created, it will automatically create namespace 0 and populate it with
	// the core opc ua nodes.
	s, err := flags.New()
	if err != nil {
		log.Fatalf("Error creating server: %s", err)
	}

	// Create some map namespaces.  These are backed by go map[string]any
	// which may be more convenient for some use cases than the NodeNamespace which requires
	// your application's data structure to match the opcua node model.
	myMapNamespace1 := server.NewMapNamespace(s, "MyTestNamespace")
	log.Printf("map namespace 1 added at index %d", myMapNamespace1.ID())
	myMapNamespace2 := server.NewMapNamespace(s, "SomeOtherNamespace")
	log.Printf("map namespace 2 added at index %d", myMapNamespace2.ID())

	// fill them with data.
	myMapNamespace1.Data["Tag1"] = 123.4
	myMapNamespace1.Data["Tag2"] = 42
	myMapNamespace1.Data["Tag3.Tag4"] = "some string"
	myMapNamespace1.Data["Tag5"] = true
	myMapNamespace1.Data["Tag6"] = time.Now()

	myMapNamespace2.Data["Tag7"] = 56.78
	myMapNamespace2.Data["Tag8"] = 92
	myMapNamespace2.Data["Tag9"] = "different string"
	myMapNamespace2.Data["Tag10"] = false
	myMapNamespace2.Data["Tag11"] = time.Now().Add(time.Hour)

	// simulate a background process updating the data in the map namespace.
	go func() {
		updates := 0
		num := 42
		tag5 := true
		time.Sleep(time.Second * 10)
		for {
			updates++
			num++
			// you can manually lock and change the value, then manually trigger the change notification
			myMapNamespace1.Mu.Lock()
			myMapNamespace1.Data["Tag2"] = num
			myMapNamespace1.ChangeNotification("Tag2")
			myMapNamespace1.Mu.Unlock()
			if updates == 10 {
				// or you can do it with the built-in functions.
				// which handles the locking and triggering
				tag5 = !tag5
				myMapNamespace1.SetValue("Tag5", tag5)
				updates = 0
			}
			time.Sleep(time.Second)
		}
	}()

	// simulate monitoring one of the namespaces for change events.
	// this is how you would be notified when a write to the map
	// occurs through the opc ua server
	go func() {
		for {
			changedKey := <-myMapNamespace2.ExternalNotification
			log.Printf("%s changed to %v", changedKey, myMapNamespace2.GetValue(changedKey))
		}
	}()

	// add the namespaces to the server. If you want them to show up in a browse, you'll
	// also have to add a reference to them (probably from the object node).
	rootObjNode := s.Node(ua.NewNumericNodeID(0, id.ObjectsFolder))

	// then we add the namespace to the server and add a reference to it from the object node.
	// the object node of the map namespace is a virtual node that contains all the "nodes" for each
	// map key
	rootObjNode.AddRef(myMapNamespace1.Objects(), id.HasComponent, true)
	rootObjNode.AddRef(myMapNamespace2.Objects(), id.HasComponent, true)

	// Start the server
	// Note that you can add namespaces before or after starting the server.
	if err := s.Start(ctx); err != nil {
		log.Fatalf("Error starting server, exiting: %s", err)
	}
	defer func() { _ = s.Close() }()

	log.Print("listening on ", s.URLs(), ", press CTRL-C to exit")
	<-ctx.Done()
	log.Printf("Shutting down the server...")
}
