// SPDX-License-Identifier: MIT

package pubsub

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/skscases"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
)

// keyConn is a connection with a secured WriterGroup.
func keyConn(name, url string, pub uint16, services []*ua.EndpointDescription) *ua.PubSubConnectionDataType {
	return AttachWriterGroups(UDPConnection(name, url, pub), keyWriterGroup("wg", services))
}

func keyWriterGroup(name string, services []*ua.EndpointDescription) *ua.WriterGroupDataType {
	g := Secure(WriterGroup(name, 1, time.Second), ua.MessageSecurityModeSignAndEncrypt, "g")
	g.SecurityKeyServices = services
	return g
}

func keyReader(name string, services []*ua.EndpointDescription) *ua.DataSetReaderDataType {
	r := DataSetReader(name, uint16(1), 1, 1, nil)
	r.SecurityMode, r.SecurityGroupID, r.SecurityKeyServices = ua.MessageSecurityModeSign, "g", services
	return r
}

func keyReaderGroup(name string, services []*ua.EndpointDescription, readers ...*ua.DataSetReaderDataType) *ua.ReaderGroupDataType {
	g := Secure(ReaderGroup(name, readers...), ua.MessageSecurityModeSign, "g")
	g.SecurityKeyServices = services
	return g
}

const keyURL1, keyURL2 = "opc.udp://239.1.2.3:14841", "opc.udp://239.1.2.4:14841"

// TestKeyServicesEntryPoints: objects that name the same Security Key Service share a
// SecurityGroup; a SecurityGroupId of two of them is refused wherever it can enter the
// runtime, before anything is changed, with a KeySource of the application or
// without. A safeguard of this implementation (OPC 10000-14 §6.2.5.4 has both the
// SecurityGroupId and the ApplicationUri of the SKS in the key).
func TestKeyServicesEntryPoints(t *testing.T) {
	t.Parallel()
	for _, tc := range skscases.Cases() {
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()
			check := func(what string, err error) {
				t.Helper()
				if tc.Shared {
					require.NoError(t, err, what)
					return
				}
				require.ErrorIs(t, err, ua.StatusBadConfigurationError, what)
				var ce *ConfigError
				require.ErrorAs(t, err, &ce, what)
				require.Contains(t, ce.Path, `connection "b"`, what)
				require.Contains(t, ce.Msg, `the SecurityGroup "g"`, what)
			}
			ring := security.NewKeyRing("g", security.Aes128CTR())
			for _, opts := range [][]Option{nil, {WithKeySource("g", ring)}} {
				opts = append(opts, WithDefaultSecurityKeyServices(func() []*ua.EndpointDescription { return tc.Defaults }))
				a := keyConn("a", keyURL1, 1, tc.A)
				both := NewConfiguration(nil, a, keyConn("b", keyURL2, 2, tc.B))
				if tc.Defaults == nil {
					check("Validate", Validate(both))
				} else {
					require.NoError(t, Validate(both), "the defaults are not part of it")
				}
				_, err := New(both, opts...)
				check("New", err)
				run := func(what string, do func(p *PubSub) error) {
					t.Helper()
					p, err := New(NewConfiguration(nil, a, UDPConnection("b", keyURL2, uint16(2))), opts...)
					require.NoError(t, err)
					defer func() { _ = p.Close() }()
					before := p.Configuration()
					check(what, do(p))
					if !tc.Shared {
						require.Equal(t, before, p.Configuration(), what)
					}
				}
				b := func(p *PubSub) ComponentID {
					info, ok := p.Lookup(KindConnection, Root, "b")
					require.True(t, ok)
					return info
				}
				run("AddConnection", func(p *PubSub) error {
					require.NoError(t, p.RemoveConnection(b(p)))
					c := UDPConnection("b", keyURL2, uint16(2))
					c.ReaderGroups = []*ua.ReaderGroupDataType{keyReaderGroup("rg", tc.B)}
					before := p.Configuration()
					_, err := p.AddConnection(c)
					if !tc.Shared {
						require.Equal(t, before, p.Configuration())
						_, _ = p.AddConnection(UDPConnection("b", keyURL2, uint16(2)))
					}
					return err
				})
				run("AddWriterGroup", func(p *PubSub) error {
					_, err := p.AddWriterGroup(b(p), keyWriterGroup("wg", tc.B))
					return err
				})
				run("AddReaderGroup", func(p *PubSub) error {
					_, err := p.AddReaderGroup(b(p), keyReaderGroup("rg", nil, keyReader("r", tc.B)))
					if !tc.Shared || len(tc.Defaults) == 0 || len(tc.A) == 0 || tc.Name == "one empty and the default" {
						return err
					}
					// The group has the default, which is another SKS.
					require.ErrorIs(t, err, ua.StatusBadConfigurationError)
					return nil
				})
				run("AddDataSetReader", func(p *PubSub) error {
					rg, err := p.AddReaderGroup(b(p), ReaderGroup("rg"))
					require.NoError(t, err)
					before := p.Configuration()
					_, err = p.AddDataSetReader(rg, keyReader("r", tc.B))
					if !tc.Shared {
						require.Equal(t, before, p.Configuration())
						require.NoError(t, p.RemoveReaderGroup(rg))
					}
					return err
				})
			}
		})
	}
}

// TestKeyServicesShared: any number of WriterGroups, ReaderGroups and DataSetReaders,
// of several connections, share a SecurityGroup, and a SecurityGroup is free for
// another SKS when nothing uses it any more.
func TestKeyServicesShared(t *testing.T) {
	t.Parallel()
	x, y := []*ua.EndpointDescription{skscases.Pull("urn:x")}, []*ua.EndpointDescription{skscases.Pull("urn:y")}
	var conns []*ua.PubSubConnectionDataType
	for i, url := range []string{keyURL1, keyURL2} {
		c := keyConn([]string{"a", "b"}[i], url, uint16(i+1), x)
		c.WriterGroups = append(c.WriterGroups, keyWriterGroup("wg2", x), keyWriterGroup("wg3", nil))
		for j, g := range c.WriterGroups {
			g.WriterGroupID = uint16(10*i + j + 1)
		}
		c.ReaderGroups = []*ua.ReaderGroupDataType{keyReaderGroup("rg", x, keyReader("r1", x), keyReader("r2", nil)), keyReaderGroup("rg2", nil, keyReader("r1", x))}
		conns = append(conns, c)
	}
	p, err := New(NewConfiguration(nil, conns...))
	require.NoError(t, err)
	defer func() { _ = p.Close() }()
	_, err = p.AddConnection(keyConn("c", "opc.udp://239.1.2.5:14841", 3, y))
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	for _, name := range []string{"a", "b"} {
		info, _ := p.Lookup(KindConnection, Root, name)
		require.NoError(t, p.RemoveConnection(info))
	}
	_, err = p.AddConnection(keyConn("c", "opc.udp://239.1.2.5:14841", 3, y))
	require.NoError(t, err)
}

// A panic of the function of the application counts as no defaults.
func TestKeyServicesDefaultsPanic(t *testing.T) {
	t.Parallel()
	p, err := New(nil, WithDefaultSecurityKeyServices(func() []*ua.EndpointDescription { panic("boom") }))
	require.NoError(t, err)
	defer func() { _ = p.Close() }()
	_, err = p.AddConnection(keyConn("a", keyURL1, 1, nil))
	require.NoError(t, err)
}
