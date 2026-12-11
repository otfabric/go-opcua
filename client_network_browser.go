// SPDX-License-Identifier: MIT

package opcua

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/internal/mdns"
	"github.com/otfabric/go-opcua/ua"
)

// DefaultMaxServersOnNetwork is the number of servers a [NetworkBrowser] keeps
// by default.
const DefaultMaxServersOnNetwork = 1024

// NetworkBrowserConfig configures a [NetworkBrowser]. The zero value is valid.
type NetworkBrowserConfig struct {
	// Interfaces restricts mDNS to the network interfaces with these names,
	// e.g. "eth0". By default every interface that is up and multicast
	// capable is used, except loopback and point-to-point interfaces.
	Interfaces []string
	// IPv4Only keeps mDNS off IPv6 (ff02::fb).
	IPv4Only bool
	// MaxServers bounds the table (0: DefaultMaxServersOnNetwork). Servers
	// announced beyond it are ignored until others disappear.
	MaxServers int
	// Logger receives diagnostics. Nil disables logging.
	Logger *slog.Logger
}

// NetworkBrowser finds the OPC UA servers that announce themselves with mDNS
// on the local network, for a client without a Local Discovery Server with
// the MulticastExtension to ask ([FindServersOnNetwork]): "These Clients can
// support an mDNS Responder which understands how OPC UA concepts are mapped
// to mDNS messages and maintains the same table of Servers as maintained by
// the LDS-ME" (Part 12 §4.3.4).
//
// Anyone on the network can announce anything: a discovery URL found here is a
// hint, and the security of the connection is that of its certificates.
type NetworkBrowser struct {
	node *mdns.Node
	log  *callback.Logger

	mu     sync.Mutex
	nextID uint32
	// servers is the table, in the order of the RecordIDs. The elements are
	// not changed: a changed server is a new element.
	servers []networkServer
}

type networkServer struct {
	typ, key string
	rec      *ua.ServerOnNetwork
}

// NewNetworkBrowser starts to browse the local network. It uses UDP port 5353,
// which it shares with a system responder such as Avahi or Bonjour, and needs
// no system service. The application closes the browser.
func NewNetworkBrowser(cfg NetworkBrowserConfig) (*NetworkBrowser, error) {
	conns, skipped, err := mdns.ListenNames(cfg.Interfaces, cfg.IPv4Only)
	if err != nil {
		return nil, fmt.Errorf("opcua: network browser: %w", err)
	}
	return newNetworkBrowser(conns, skipped, cfg)
}

// newNetworkBrowser browses with conns. skipped are the errors of the
// interfaces that are not used.
func newNetworkBrowser(conns []mdns.PacketConn, skipped []error, cfg NetworkBrowserConfig) (*NetworkBrowser, error) {
	b := &NetworkBrowser{log: callback.NewLogger(cfg.Logger)}
	if b.log == nil {
		b.log = silentLogger()
	}
	for _, err := range skipped {
		b.log.Warn("network browser: interface not used", "error", err)
	}
	if cfg.MaxServers <= 0 {
		cfg.MaxServers = DefaultMaxServersOnNetwork
	}
	var err error
	if b.node, err = mdns.New(mdns.Config{Conns: conns, Logger: b.log.Slog(), MaxInstances: cfg.MaxServers}); err != nil {
		return nil, fmt.Errorf("opcua: network browser: %w", err)
	}
	// The service types of Part 12 §C.1, Table C.1.
	err = errors.Join(b.node.Browse(mdns.ServiceOPCUATCP, b.onEvent), b.node.Browse(mdns.ServiceOPCUATLS, b.onEvent))
	return b, err
}

// onEvent applies what mDNS reports to the table.
func (b *NetworkBrowser) onEvent(e mdns.Event) {
	in := e.Instance
	key := strings.ToLower(in.Name)
	discoveryURL, caps, ok := mdns.DiscoveryURL(in)
	if !ok && !e.Removed {
		b.log.Debug("network browser: ignored an announcement that is not a usable OPC UA server", "instance", in.Name, "host", in.Host)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	i := slices.IndexFunc(b.servers, func(s networkServer) bool { return s.typ == in.Type && s.key == key })
	switch {
	case e.Removed || !ok:
		if i >= 0 {
			b.servers = slices.Delete(b.servers, i, i+1)
		}
	case i >= 0:
		b.servers[i].rec = &ua.ServerOnNetwork{
			RecordID: b.servers[i].rec.RecordID, ServerName: in.Name, DiscoveryURL: discoveryURL, ServerCapabilities: caps,
		}
	default:
		b.servers = append(b.servers, networkServer{typ: in.Type, key: key, rec: &ua.ServerOnNetwork{
			RecordID: b.nextID, ServerName: in.Name, DiscoveryURL: discoveryURL, ServerCapabilities: caps,
		}})
		b.nextID++
	}
}

// Servers returns the servers found so far that have every one of the
// capabilities (Part 12 Annex D, e.g. "DA"), in the order they were found. A
// server is usually found within a second, and gone when it says so or its
// records expire.
//
// ServerName is the name of the mDNS service instance. A server with a
// DiscoveryUrl for opc.tcp and one for opc.wss is there twice.
func (b *NetworkBrowser) Servers(capabilities ...string) []*ua.ServerOnNetwork {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []*ua.ServerOnNetwork
	for _, s := range b.servers {
		if mdns.HasCapabilities(s.rec.ServerCapabilities, capabilities) {
			rec := *s.rec
			rec.ServerCapabilities = slices.Clone(rec.ServerCapabilities)
			out = append(out, &rec)
		}
	}
	return out
}

// Close stops the browser and closes its sockets. It is safe to call more
// than once.
func (b *NetworkBrowser) Close() error { return b.node.Close() }
