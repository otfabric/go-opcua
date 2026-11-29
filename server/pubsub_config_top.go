// SPDX-License-Identifier: MIT

package server

import (
	"slices"

	"github.com/otfabric/go-opcua/ua"
)

// pubsubTop are the top-level fields of the PubSub configuration that
// CloseAndUpdate changes and the runtime does not have (Part 14 §6.2.12.4,
// §9.1.3.7.6). It is not changed, but replaced in the PubSub transaction.
type pubsubTop struct {
	services []*ua.EndpointDescription
	props    []*ua.KeyValuePair
}

// noPubSubTop are the top-level fields of a server without any.
var noPubSubTop = &pubsubTop{}

// pubsubTop returns the top-level fields, never nil.
func (s *Server) pubsubTop() *pubsubTop {
	if t := s.ps.top.Load(); t != nil {
		return t
	}
	return noPubSubTop
}

// fill sets the top-level fields of cfg.
func (t *pubsubTop) fill(cfg *ua.PubSubConfiguration2DataType) {
	cfg.DefaultSecurityKeyServices, cfg.ConfigurationProperties = t.services, t.props
}

// merge returns t after the CloseAndUpdate of a file, t itself when nothing
// changes: "The DefaultSecurityKeyServices field is ignored if the array is
// null or empty. If the array contains entries, the existing
// DefaultSecurityKeyServices are replaced"; "The ConfigurationProperties field
// is merged with the existing ConfigurationProperties. If a key is provided
// with a value, the key is either inserted or it replaces the value of an
// existing key. If a key is provided with a null value, the key is deleted if
// it exists" (Part 14 §9.1.3.7.6).
func (t *pubsubTop) merge(file *ua.PubSubConfiguration2DataType) *pubsubTop {
	n := &pubsubTop{services: t.services, props: slices.Clone(t.props)}
	if services := withoutNil(file.DefaultSecurityKeyServices); len(services) > 0 {
		n.services = services
	}
	for _, kv := range withoutNil(file.ConfigurationProperties) {
		if kv.Key == nil || kv.Key.Name == "" {
			continue // no key is provided
		}
		i := slices.IndexFunc(n.props, func(p *ua.KeyValuePair) bool { return sameEncoding(p.Key, kv.Key) })
		null := kv.Value == nil || kv.Value.Value() == nil
		switch {
		case null && i >= 0:
			n.props = slices.Delete(n.props, i, i+1)
		case null:
		case i >= 0:
			n.props[i] = kv
		default:
			n.props = append(n.props, kv)
		}
	}
	var a, b ua.PubSubConfiguration2DataType
	t.fill(&a)
	n.fill(&b)
	if sameEncoding(&a, &b) {
		return t
	}
	return n
}

func withoutNil[T any](xs []*T) []*T {
	return slices.DeleteFunc(slices.Clone(xs), func(x *T) bool { return x == nil })
}

// PubSubDefaultSecurityKeyServices returns the DefaultSecurityKeyServices of
// the PubSub configuration: those of the groups and DataSetReaders that have
// no SecurityKeyServices (Part 14 §6.2.12.4). CloseAndUpdate sets them, and
// [WithPubSubStore] keeps them. It is the DefaultSecurityKeyServices of an
// sks.Puller on the runtime of the server. The caller does not change the
// elements.
func (s *Server) PubSubDefaultSecurityKeyServices() []*ua.EndpointDescription {
	return slices.Clone(s.pubsubTop().services)
}
