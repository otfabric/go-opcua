// SPDX-License-Identifier: MIT

package pubsub

import (
	"math/rand/v2"
	"net"

	"github.com/otfabric/go-opcua/internal/publisherid"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// defaultPublisherID returns the default PublisherId configured, or creates one
// with the MAC address of one of the network interfaces ifs, as Part 14 §6.2.7.1
// recommends. There is no Server port: two random bytes tell the runtimes of a
// host apart.
func defaultPublisherID(configured uint64, ifs []net.Interface) uint64 {
	if configured != 0 {
		return configured
	}
	if id, ok := publisherid.FromInterfaces(ifs, uint16(rand.Uint32())); ok {
		return id
	}
	// "A zero UInteger" is an invalid PublisherId (§6.2.7.1).
	return rand.Uint64() | 1
}

// DefaultPublisherID returns the default PublisherId of the application for a
// transport profile: a UInt64, and the same as a String for the JSON message
// mapping of a broker (Part 14 §6.2.7.1). See [WithDefaultPublisherID].
func (p *PubSub) DefaultPublisherID(transportProfileURI string) *ua.Variant {
	return p.defaultPublisher(transportProfileURI).Variant()
}

func (p *PubSub) defaultPublisher(profile string) message.PublisherID {
	if isJSONProfile(profile) {
		return message.StringPublisherID(p.defaultPub.String())
	}
	return p.defaultPub
}

// publisherOf returns the PublisherId of a connection: the configured one, or
// the default one, which "is used if it is not assigned by a configuration tool"
// (Part 14 §6.2.7.1).
func (p *PubSub) publisherOf(c *ua.PubSubConnectionDataType) (id message.PublisherID, configured bool) {
	if id, ok, _ := publisherIDOf(c.PublisherID); ok {
		return id, true
	}
	return p.defaultPublisher(c.TransportProfileURI), false
}

// publishes notes that a connection has a WriterGroup: without a PublisherId it
// then has the default one, also in its configuration, and keeps it. That of a
// connection that only subscribes stays null, as it "is only relevant for the
// Publisher functionality" (Part 14 §6.2.7.1). p.mu is held.
func (c *connection) publishes() {
	if !c.hasPub {
		c.hasPub = true
		c.cfg.PublisherID = c.pubID.Variant()
	}
}

// PublisherID returns the PublisherId of a connection, nil for one that only
// subscribes and has none configured.
func (p *PubSub) PublisherID(conn ComponentID) (*ua.Variant, error) {
	p.lock()
	defer p.unlock()
	c, ok := p.comps[conn].(*connection)
	if !ok {
		return nil, notFound(KindConnection, conn)
	}
	return c.cfg.PublisherID, nil
}
