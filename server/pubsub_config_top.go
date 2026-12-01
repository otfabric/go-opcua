// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"fmt"
	"slices"

	"github.com/otfabric/go-opcua/internal/keyservices"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// pubsubTop are the top-level fields of the PubSub configuration that
// CloseAndUpdate changes and the runtime does not have (Part 14 §6.2.12.4,
// §9.1.3.7.6). It is not changed, but replaced in the PubSub transaction.
type pubsubTop struct {
	services []*ua.EndpointDescription
	props    []*ua.KeyValuePair
}

// pubsubTop returns the top-level fields, never nil: those of the options of
// the server before others are applied.
func (s *Server) pubsubTop() *pubsubTop {
	if t := s.ps.top.Load(); t != nil {
		return t
	}
	return &s.cfg.pubsubTop
}

// WithPubSubDefaultSecurityKeyServices sets the DefaultSecurityKeyServices of
// the PubSub configuration: "The value is as default if not overwritten in the
// groups or DataSetReaders" (Part 14 §6.2.12.4). They are in the
// PubSubConfiguration file, whose CloseAndUpdate replaces them, and the caller
// of SetSecurityKeys for a group without SecurityKeyServices must be one of
// them ([Server.EnableSecurityKeyPush]). An sks.Puller pulls from them with
// [Server.PubSubDefaultSecurityKeyServices]. Those of a configuration
// [WithPubSubStore] restores, none included, replace them.
//
// Each needs an ApplicationUri, the ApplicationType Server (pull) or Client
// (push), and the SecurityMode SignAndEncrypt (§6.2.5.4 Table 40). It needs
// [WithPubSub].
func WithPubSubDefaultSecurityKeyServices(services ...*ua.EndpointDescription) Option {
	return func(c *serverConfig) error {
		for i, ep := range services {
			if err := checkKeyService(ep); err != nil {
				return fmt.Errorf("server: WithPubSubDefaultSecurityKeyServices: %d %w", i, err)
			}
		}
		c.pubsubTop.services = slices.Clone(services)
		return nil
	}
}

// checkKeyService checks an element of SecurityKeyServices: the ApplicationUri,
// "the main key for the identification of the SKS", and the ApplicationTypes
// and the SecurityMode Table 40 allows (Part 14 §6.2.5.4).
func checkKeyService(ep *ua.EndpointDescription) error {
	switch {
	case ep == nil || ep.Server == nil || ep.Server.ApplicationURI == "":
		return errors.New("has no ApplicationUri")
	case ep.Server.ApplicationType != ua.ApplicationTypeServer && ep.Server.ApplicationType != ua.ApplicationTypeClient:
		return fmt.Errorf("has the ApplicationType %v", ep.Server.ApplicationType)
	case ep.SecurityMode != ua.MessageSecurityModeSignAndEncrypt:
		return fmt.Errorf("has the SecurityMode %v", ep.SecurityMode)
	}
	return nil
}

// validKeyServices reports whether the SecurityKeyServices of a file are valid
// (§6.2.12.4: "The general definition for the SecurityKeyServices parameter is
// in 6.2.5.4"). Those the configuration has, old, are: a file that is read and
// written changes nothing.
func validKeyServices(services, old []*ua.EndpointDescription) bool {
	return !slices.ContainsFunc(services, func(ep *ua.EndpointDescription) bool { return ep != nil && checkKeyService(ep) != nil }) ||
		sameKeyServices(services, old)
}

func sameKeyServices(a, b []*ua.EndpointDescription) bool {
	return sameEncoding(&ua.WriterGroupDataType{SecurityKeyServices: a}, &ua.WriterGroupDataType{SecurityKeyServices: b})
}

// WithPubSubConfigurationProperties sets the ConfigurationProperties of the
// PubSub configuration: "additional properties for the PubSub configuration",
// whose meaning is that of transport protocol mappings or vendor-specific (Part
// 14 §6.2.12.4). They are in the PubSubConfiguration file, whose CloseAndUpdate
// merges others into them by key (§9.1.3.7.6). Those of a configuration
// [WithPubSubStore] restores, none included, replace them. It needs
// [WithPubSub].
func WithPubSubConfigurationProperties(props ...*ua.KeyValuePair) Option {
	return func(c *serverConfig) error {
		for i, kv := range props {
			if kv == nil || kv.Key == nil || kv.Key.Name == "" {
				return fmt.Errorf("server: WithPubSubConfigurationProperties: %d has no key", i)
			}
		}
		c.pubsubTop.props = (&pubsubTop{}).merge(&ua.PubSubConfiguration2DataType{ConfigurationProperties: props}).props
		return nil
	}
}

// checkKeyServiceUses refuses a configuration that uses a SecurityGroupId with
// several Security Key Services (pubsub.Validate), with the
// DefaultSecurityKeyServices defaults of what has none.
func checkKeyServiceUses(cfg *ua.PubSubConfigurationDataType, defaults []*ua.EndpointDescription) error {
	if c := keyservices.Check(keyservices.Uses(cfg, defaults)); c != nil {
		return &pubsub.ConfigError{Path: c.Second.Path(), Msg: c.Error()}
	}
	return nil
}

// withKeyServices runs f, which brings the runtime to a configuration with the
// top-level fields t: the runtime checks it with their DefaultSecurityKeyServices. The
// caller holds the PubSub transaction.
func (s *Server) withKeyServices(t *pubsubTop, f func() error) error {
	s.ps.coming.Store(t)
	defer s.ps.coming.Store(nil)
	return f()
}

// checkedKeyServices are the DefaultSecurityKeyServices the runtime checks with.
func (s *Server) checkedKeyServices() []*ua.EndpointDescription {
	if t := s.ps.coming.Load(); t != nil {
		return t.services
	}
	return s.pubsubTop().services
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
// it exists" (Part 14 §9.1.3.7.6). The property the server adds to a stored
// configuration is not one of them.
func (t *pubsubTop) merge(file *ua.PubSubConfiguration2DataType) *pubsubTop {
	n := &pubsubTop{services: t.services, props: slices.Clone(t.props)}
	if services := withoutNil(file.DefaultSecurityKeyServices); len(services) > 0 {
		n.services = services
	}
	for _, kv := range withoutNil(file.ConfigurationProperties) {
		if kv.Key == nil || kv.Key.Name == "" || isPubSubState(kv) {
			continue // no key is provided, or that of the store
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
// no SecurityKeyServices (Part 14 §6.2.12.4). [WithPubSubDefaultSecurityKeyServices] and
// CloseAndUpdate set them, and [WithPubSubStore] keeps them. It is the DefaultSecurityKeyServices of an
// sks.Puller on the runtime of the server. The caller does not change the
// elements.
func (s *Server) PubSubDefaultSecurityKeyServices() []*ua.EndpointDescription {
	return slices.Clone(s.pubsubTop().services)
}
