// SPDX-License-Identifier: MIT

// Package keyservices resolves which Security Key Service (SKS) supplies the keys
// of the SecurityGroups of a PubSub configuration (OPC 10000-14 §6.2.5.4,
// §6.2.9.11, §6.2.12.4).
//
// "The combination of SecurityGroupId and SKS ApplicationUri is the unique key for
// a SecurityGroup in a PubSub application" (§6.2.5.4): a configuration may use one
// SecurityGroupId under two SKSs. This implementation keeps the keys by the
// SecurityGroupId alone and refuses such a configuration ([Check]). It is a
// safeguard of the implementation, not a rule of Part 14. Any number of objects
// may share a SecurityGroup of one SKS.
package keyservices

import (
	"fmt"
	"slices"
	"strings"

	"github.com/otfabric/go-opcua/ua"
)

// Use is a WriterGroup, ReaderGroup or DataSetReader that secures messages with a
// SecurityGroup.
type Use struct {
	SecurityGroupID string
	// Services are the effective SecurityKeyServices: those of the object, else
	// of the ReaderGroup of a DataSetReader (§6.2.9.11), else the default ones
	// (§6.2.12.4).
	Services []*ua.EndpointDescription

	connection, group, reader string
	writers                   bool
}

// Path locates the object in the configuration.
func (u Use) Path() string {
	kind := "reader group"
	if u.writers {
		kind = "writer group"
	}
	p := fmt.Sprintf("connection %q: %s %q", u.connection, kind, u.group)
	if u.reader != "" {
		p += fmt.Sprintf(": reader %q", u.reader)
	}
	return p
}

// Uses returns the uses of cfg with the DefaultSecurityKeyServices defaults.
func Uses(cfg *ua.PubSubConfigurationDataType, defaults []*ua.EndpointDescription) []Use {
	if cfg == nil {
		return nil
	}
	var out []Use
	for _, c := range cfg.Connections {
		out = append(out, Connection(c, defaults)...)
	}
	return out
}

// Connection returns the uses of c.
func Connection(c *ua.PubSubConnectionDataType, defaults []*ua.EndpointDescription) []Use {
	if c == nil {
		return nil
	}
	var out []Use
	for _, g := range c.WriterGroups {
		out = append(out, WriterGroup(c.Name, g, defaults)...)
	}
	for _, g := range c.ReaderGroups {
		out = append(out, ReaderGroup(c.Name, g, defaults)...)
	}
	return out
}

// WriterGroup returns the use of g of the connection, none if it secures no messages.
func WriterGroup(connection string, g *ua.WriterGroupDataType, defaults []*ua.EndpointDescription) []Use {
	if g == nil {
		return nil
	}
	return use(g.SecurityMode, Use{SecurityGroupID: g.SecurityGroupID, connection: connection, group: g.Name, writers: true}, g.SecurityKeyServices, defaults)
}

// ReaderGroup returns the uses of g of the connection and its DataSetReaders.
func ReaderGroup(connection string, g *ua.ReaderGroupDataType, defaults []*ua.EndpointDescription) []Use {
	if g == nil {
		return nil
	}
	out := use(g.SecurityMode, Use{SecurityGroupID: g.SecurityGroupID, connection: connection, group: g.Name}, g.SecurityKeyServices, defaults)
	for _, r := range g.DataSetReaders {
		out = append(out, Reader(connection, g, r, defaults)...)
	}
	return out
}

// Reader returns the use of r of the group g of the connection. One that has no
// SecurityMode of its own is secured as g is (§6.2.9.9).
func Reader(connection string, g *ua.ReaderGroupDataType, r *ua.DataSetReaderDataType, defaults []*ua.EndpointDescription) []Use {
	if r == nil {
		return nil
	}
	services := r.SecurityKeyServices
	if len(services) == 0 {
		services = g.SecurityKeyServices
	}
	return use(r.SecurityMode, Use{SecurityGroupID: r.SecurityGroupID, connection: connection, group: g.Name, reader: r.Name}, services, defaults)
}

func use(mode ua.MessageSecurityMode, u Use, services, defaults []*ua.EndpointDescription) []Use {
	if u.SecurityGroupID == "" || mode != ua.MessageSecurityModeSign && mode != ua.MessageSecurityModeSignAndEncrypt {
		return nil
	}
	u.Services = services
	if len(services) == 0 {
		u.Services = defaults
	}
	return []Use{u}
}

// Identity returns what identifies the SKS of services, sorted: "The main key for
// the identification of the SKS is the ApplicationUri" (§6.2.5.4). Whether the keys
// are pulled or pushed, the URLs and the order make no difference. Several
// ApplicationUris are the instances of one redundant SKS: "each Server in the
// redundant set shall have one entry in the array". An element without an
// ApplicationUri, which Table 40 does not allow, but which keys can be pulled from,
// is identified by its URLs; one that no key can come from is not looked at.
func Identity(services []*ua.EndpointDescription) []string {
	var ids []string
	for _, ep := range services {
		if ep == nil || ep.Server == nil {
			continue
		}
		switch {
		case ep.Server.ApplicationURI != "":
			ids = append(ids, ep.Server.ApplicationURI)
		case ep.Server.ApplicationType == ua.ApplicationTypeServer:
			urls := slices.Clone(ep.Server.DiscoveryURLs)
			if len(urls) == 0 && ep.EndpointURL != "" {
				urls = []string{ep.EndpointURL}
			}
			if len(urls) > 0 {
				slices.Sort(urls)
				ids = append(ids, "without ApplicationUri, at "+strings.Join(slices.Compact(urls), " "))
			}
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// Conflict is a SecurityGroupId that two objects use with different SKSs.
type Conflict struct {
	First, Second Use
}

// Error describes the conflict without the path of Second.
func (c *Conflict) Error() string {
	name := func(u Use) string { return strings.Join(Identity(u.Services), ", ") }
	return fmt.Sprintf("the SecurityGroup %q is of the Security Key Service %s here and of %s in %s: this implementation has the keys of a SecurityGroup by its SecurityGroupId alone; "+
		"give both the same SecurityKeyServices, or one of them another SecurityGroupId", c.Second.SecurityGroupID, name(c.Second), name(c.First), c.First.Path())
}

// Check returns the first use of a SecurityGroup that names another SKS than one
// before, nil if there is none. Uses that name no SKS conflict with none.
func Check(uses []Use) *Conflict {
	type named struct {
		use Use
		ids []string
	}
	first := map[string]named{}
	for _, u := range uses {
		ids := Identity(u.Services)
		if len(ids) == 0 {
			continue
		}
		f, ok := first[u.SecurityGroupID]
		if !ok {
			first[u.SecurityGroupID] = named{u, ids}
		} else if !slices.Equal(f.ids, ids) {
			return &Conflict{First: f.use, Second: u}
		}
	}
	return nil
}
