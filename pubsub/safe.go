// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"errors"
	"fmt"

	"github.com/otfabric/go-opcua/pubsub/jsonmsg"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// The application provides KeySources, KeySourceLookups and transports. The
// runtime calls them on its own goroutines, where a panic would end the
// program: it counts (Counters.Panics) and becomes an error.

var (
	// errDecodePanic is the decode error of a message whose decoding
	// panicked (a bug of the decoder or of a KeySource); see [PubSub.protect].
	errDecodePanic = errors.New("pubsub: decoding the message panicked")
	errEncodePanic = errors.New("pubsub: encoding the message panicked")
	errKeysPanic   = fmt.Errorf("pubsub: the KeySource panicked: %w", security.ErrNoKeys)
	errTransport   = errors.New("pubsub: the transport panicked")
)

// guard runs f and returns its error, or err if it panics.
func (p *PubSub) guard(what string, err error, f func() error) error {
	res := err
	p.protect(what, func() { res = f() })
	return res
}

// safeCodec is a codec without panics.
type safeCodec struct {
	p *PubSub
	c codec
}

func (s safeCodec) Encode(nm *message.NetworkMessage, opts *uadp.EncodeOptions) (b []byte, err error) {
	err = s.p.guard("encode", errEncodePanic, func() (err error) {
		b, err = s.c.Encode(nm, opts)
		return err
	})
	return b, err
}

func (s safeCodec) EncodeChunks(nm *message.NetworkMessage, opts *uadp.EncodeOptions, maxSize int) (parts [][]byte, err error) {
	err = s.p.guard("encode", errEncodePanic, func() (err error) {
		parts, err = s.c.EncodeChunks(nm, opts, maxSize)
		return err
	})
	return parts, err
}

func (s safeCodec) MessageSize(nm *message.NetworkMessage, m *message.DataSetMessage, opts *uadp.EncodeOptions) (n int, err error) {
	err = s.p.guard("encode", errEncodePanic, func() (err error) {
		n, err = s.c.MessageSize(nm, m, opts)
		return err
	})
	return n, err
}

func (s safeCodec) Overhead(nm *message.NetworkMessage, opts *uadp.EncodeOptions) (header, trailer int, err error) {
	err = s.p.guard("encode", errEncodePanic, func() (err error) {
		header, trailer, err = s.c.Overhead(nm, opts)
		return err
	})
	return header, trailer, err
}

func (s safeCodec) EncodeMetaData(m *jsonmsg.MetaDataMessage) (b []byte, err error) {
	err = s.p.guard("encode", errEncodePanic, func() (err error) {
		b, err = s.c.EncodeMetaData(m)
		return err
	})
	return b, err
}

func (s safeCodec) Decode(b []byte, opts *decodeOptions) (nm *message.NetworkMessage, err error) {
	err = s.p.guard("decode", errDecodePanic, func() (err error) {
		nm, err = s.c.Decode(b, opts)
		return err
	})
	return nm, err
}

func (s safeCodec) DecodeReassembled(header *message.NetworkMessage, payload []byte, opts *decodeOptions) (nm *message.NetworkMessage, err error) {
	err = s.p.guard("decode", errDecodePanic, func() (err error) {
		nm, err = s.c.DecodeReassembled(header, payload, opts)
		return err
	})
	return nm, err
}

func (s safeCodec) DecodeMetaData(b []byte, opts *decodeOptions) (m *jsonmsg.MetaDataMessage, err error) {
	err = s.p.guard("decode", errDecodePanic, func() (err error) {
		m, err = s.c.DecodeMetaData(b, opts)
		return err
	})
	return m, err
}

// safeSource is a KeySource without panics.
type safeSource struct {
	p  *PubSub
	ks security.KeySource
}

// source is KeySource for the runtime itself.
func (p *PubSub) source(securityGroupID string) security.KeySource {
	ks := p.KeySource(securityGroupID)
	if ks == nil {
		return nil
	}
	return safeSource{p: p, ks: p.isolated(ks, securityGroupID)}
}

// Policy is nil after a panic, which makes the encoder or decoder fail.
func (s safeSource) Policy() (pol security.Policy) {
	s.p.protect("KeySource", func() { pol = s.ks.Policy() })
	return pol
}

func (s safeSource) CurrentKeys() (k *security.Keys, err error) {
	err = s.p.guard("KeySource", errKeysPanic, func() (err error) {
		k, err = s.ks.CurrentKeys()
		return err
	})
	return k, err
}

func (s safeSource) KeysForToken(tokenID uint32) (k *security.Keys, err error) {
	err = s.p.guard("KeySource", errKeysPanic, func() (err error) {
		k, err = s.ks.KeysForToken(tokenID)
		return err
	})
	return k, err
}

// RequestKeys asks the KeySource for new keys, if it can fetch them.
func (s safeSource) RequestKeys() {
	if r, ok := s.ks.(security.KeyRequester); ok {
		s.p.protect("KeySource", r.RequestKeys)
	}
}

// usedKeys is the KeySource of a decoder, which remembers what the decoder took
// from it.
type usedKeys struct {
	safeSource
	group  string
	asked  bool // the decoder came to the security of the message
	policy security.Policy
	keys   *security.Keys
}

// keysFor returns the KeySource of a SecurityGroup for one decoder, nil without one.
func (p *PubSub) keysFor(securityGroupID string) *usedKeys {
	ks := p.KeySource(securityGroupID)
	if ks == nil {
		return nil
	}
	return &usedKeys{safeSource: safeSource{p: p, ks: p.isolated(ks, securityGroupID)}, group: securityGroupID}
}

func (u *usedKeys) Policy() security.Policy {
	u.asked, u.policy = true, u.safeSource.Policy()
	return u.policy
}

func (u *usedKeys) KeysForToken(tokenID uint32) (*security.Keys, error) {
	k, err := u.safeSource.KeysForToken(tokenID)
	u.keys = k
	return k, err
}

// ungated is the KeySource without its restart gate.
func (u *usedKeys) ungated() security.KeySource {
	if g, ok := u.ks.(*gatedSource); ok {
		return safeSource{p: u.p, ks: u.p.isolated(g.KeySource, g.group)}
	}
	return u.safeSource
}

// requestKeys asks the KeySource of a SecurityGroup for new keys if a
// received message says that its keys will be invalid: "This bit is set if
// all keys will be made invalid. ... The Publisher needs to give Subscribers
// a reasonable time to request new keys" (Part 14 §7.2.4.4.2 Table 154). The
// message passed the verification of its signature with the keys of the group
// and its MessageNonce check.
func (p *PubSub) requestKeys(nm *message.NetworkMessage, keyGroup string) {
	if keyGroup == "" || securityOf(nm) == ua.MessageSecurityModeNone || !nm.Security.ForceKeyReset {
		return
	}
	if ks, ok := p.source(keyGroup).(safeSource); ok {
		ks.RequestKeys()
	}
}

// safeConn is a transport without panics.
type safeConn struct {
	p  *PubSub
	tc transport.Connection
}

// rawConn is the transport of a connection, for its other interfaces.
func rawConn(tc transport.Connection) transport.Connection {
	if s, ok := tc.(*safeConn); ok {
		tc = s.tc
	}
	return tc
}

// limiter is the QoSLimiter of a transport, nil if it has none.
func limiter(tc transport.Connection) transport.QoSLimiter {
	s, ok := tc.(*safeConn)
	if !ok {
		return nil
	}
	if _, ok := s.tc.(transport.QoSLimiter); !ok {
		return nil
	}
	return s
}

// MaximumQoS is 0 if that of the transport panics.
func (s *safeConn) MaximumQoS() (q byte) {
	s.p.protect("transport", func() { q = s.tc.(transport.QoSLimiter).MaximumQoS() })
	return q
}

// GrantedQoS is 0 if that of the transport panics.
func (s *safeConn) GrantedQoS(topic string) (q byte) {
	s.p.protect("transport", func() { q = s.tc.(transport.QoSLimiter).GrantedQoS(topic) })
	return q
}

// openTransport opens a transport.
func (p *PubSub) openTransport(ctx context.Context, cfg transport.Config) (transport.Connection, error) {
	s := &safeConn{p: p}
	err := p.guard("transport", errTransport, func() (err error) {
		s.tc, err = transport.Open(ctx, cfg)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (s *safeConn) Send(ctx context.Context, payload []byte, opts transport.PublishOptions) error {
	return s.p.guard("transport", errTransport, func() error { return s.tc.Send(ctx, payload, opts) })
}

func (s *safeConn) Subscribe(ctx context.Context, topic string, qos byte, h transport.Handler) (cancel func() error, err error) {
	var stop func() error
	err = s.p.guard("transport", errTransport, func() (err error) {
		stop, err = s.tc.Subscribe(ctx, topic, qos, h)
		return err
	})
	return func() error { return s.p.guard("transport", errTransport, stop) }, err
}

func (s *safeConn) MaxMessageSize() (n int) {
	s.p.protect("transport", func() { n = s.tc.MaxMessageSize() })
	return n
}

func (s *safeConn) Close() error {
	return s.p.guard("transport", errTransport, s.tc.Close)
}
