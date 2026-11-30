// SPDX-License-Identifier: MIT

package pubsub

import (
	"math/rand/v2"
	"net"

	"github.com/otfabric/go-opcua/internal/publisherid"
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
	if isJSONProfile(transportProfileURI) {
		return ua.MustVariant(p.defaultPub.String())
	}
	return p.defaultPub.Variant()
}
