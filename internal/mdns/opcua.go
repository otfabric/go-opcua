// SPDX-License-Identifier: MIT

package mdns

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The DNS-SD service types of OPC UA servers (Part 12 §C.1, Table C.1).
const (
	ServiceOPCUATCP = "_opcua-tcp._tcp" // opc.tcp
	ServiceOPCUATLS = "_opcua-tls._tcp" // opc.wss
)

// ListenNames is [Listen] for the interfaces with these names.
func ListenNames(names []string, ipv4Only bool) ([]PacketConn, []error, error) {
	opts := ListenOptions{DisableIPv6: ipv4Only}
	for _, name := range names {
		ifi, err := interfaceByName(name)
		if err != nil {
			return nil, nil, fmt.Errorf("interface %q: %w", name, err)
		}
		opts.Interfaces = append(opts.Interfaces, *ifi)
	}
	return Listen(opts)
}

// DiscoveryURL turns a DNS-SD instance of an OPC UA server into a discovery
// URL and a list of capabilities (Part 12 §C.2, §C.3). Everything in the
// instance comes from the network, so it is checked before it is handed on.
func DiscoveryURL(in Instance) (discoveryURL string, caps []string, ok bool) {
	host := strings.TrimSuffix(in.Host, ".")
	if in.Port == 0 || !ValidHostName(host) || !utf8.ValidString(in.Name) || in.Name == "" {
		return "", nil, false
	}
	path := ""
	for _, kv := range in.Text {
		key, value, _ := strings.Cut(kv, "=")
		if !utf8.ValidString(value) || strings.ContainsFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			continue
		}
		switch strings.ToLower(key) {
		case "path":
			if len(value) > 1 { // "/" stands for no path
				path = value
				if !strings.HasPrefix(path, "/") {
					path = "/" + path
				}
			}
		case "caps":
			for _, c := range strings.Split(value, ",") {
				if c = strings.TrimSpace(c); c != "" {
					caps = append(caps, c)
				}
			}
		}
	}
	scheme := "opc.tcp"
	if in.Type == ServiceOPCUATLS {
		scheme = "opc.wss"
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(int(in.Port))) + path, caps, true
}

// ValidHostName reports whether s only has the characters of a DNS host name.
func ValidHostName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return !strings.HasPrefix(s, ".") && !strings.Contains(s, "..")
}

// HasCapabilities reports whether a server has every capability of the
// filter. The comparison ignores case.
func HasCapabilities(have, filter []string) bool {
	for _, want := range filter {
		if !slices.ContainsFunc(have, func(c string) bool { return strings.EqualFold(c, want) }) {
			return false
		}
	}
	return true
}
