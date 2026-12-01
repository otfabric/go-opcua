// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"crypto/x509"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxcm"
	"github.com/otfabric/go-opcua/uafx/fxdataid"
	"github.com/otfabric/go-opcua/uafx/fxserver"
)

const brokerPassword = "hunter2"

func brokerProps() []*ua.KeyValuePair {
	return []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "username"}, Value: ua.MustVariant("u")},
		{Key: &ua.QualifiedName{Name: "password"}, Value: ua.MustVariant(brokerPassword)}}
}

// secured connects a client to the endpoint of srv of a transport, policy and mode.
func secured(t *testing.T, srv *server.Server, profile, policy string, mode ua.MessageSecurityMode) *opcua.Client {
	t.Helper()
	ctx := context.Background()
	p, err := testpki.Get()
	require.NoError(t, err)
	tlsc := opcua.TLSConfig(testutil.TLS(t).ClientConfig())
	for _, u := range srv.URLs() {
		if ua.TransportProfileForURL(u) != profile {
			continue
		}
		eps, err := opcua.GetEndpoints(ctx, u, tlsc)
		require.NoError(t, err)
		for _, e := range eps {
			if e.TransportProfileURI != profile || e.SecurityPolicyURI != policy || e.SecurityMode != mode {
				continue
			}
			cert, err := x509.ParseCertificate(e.ServerCertificate)
			require.NoError(t, err)
			opts := []opcua.Option{tlsc, opcua.AutoReconnect(false), opcua.InsecureNoSecurity(), opcua.SecurityFromEndpoint(e, ua.UserTokenTypeAnonymous)}
			if policy != ua.SecurityPolicyURINone {
				opts = append(opts, opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey), opcua.TrustedCertificates(cert))
			}
			c, err := opcua.NewClient(u, opts...)
			require.NoError(t, err)
			require.NoError(t, c.Connect(ctx))
			cleanup.Register(t, func() { _ = c.Close(ctx) })
			return c
		}
	}
	require.FailNow(t, "no endpoint", "%s %s %s", profile, policy, mode)
	return nil
}

// TestEstablishCredentials: a raw EstablishConnections whose PubSubConfiguration has the
// password of a broker changes something over an encrypted channel only, and is in no
// audit event, the one of a refused call neither. Without a password it needs none.
func TestEstablishCredentials(t *testing.T) {
	t.Parallel()
	const full, none = ua.SecurityPolicyURIBasic256Sha256, ua.SecurityPolicyURINone
	f := newFX(t, fxserver.ConnectionOptions{}, server.WithAuditing(true),
		server.HTTPSEndPoint("localhost", 0), server.TLSConfig(testutil.TLS(t).ServerConfig()),
		server.EnableSecurity(full, ua.MessageSecurityModeSign))
	ch := watchAudit(t, f)
	establish := f.child(t, f.id(ctlID), "EstablishConnections")
	call := func(c *opcua.Client, name string, mutate func(*ua.PubSubConfiguration2DataType)) ua.StatusCode {
		req := f.fullRequest(name)
		mutate(req.CommunicationConfigurations[0].PubSubConfiguration)
		args, err := uafx.EncodeEstablishConnectionsRequest(req, f.ns.Data)
		require.NoError(t, err)
		res := callRaw(t, c, f.id(ctlID), establish, args...)
		a := nextFXAudit(t, ch, ua.NewNumericNodeID(f.ns.Data, fxdataid.AuditUpdateMethodResultEventType))
		require.Equal(t, res.StatusCode, a.code)
		require.Len(t, a.inputs, 5)
		b, err := ua.Encode(ua.MustVariant(a.inputs))
		require.NoError(t, err)
		require.NotContains(t, string(b), brokerPassword)
		require.Contains(t, string(b), name, "the rest is in the event")
		return res.StatusCode
	}
	password := func(c *ua.PubSubConfiguration2DataType) { c.Connections[0].ConnectionProperties = brokerProps() }
	nested := func(c *ua.PubSubConfiguration2DataType) {
		c.Connections[1].ReaderGroups[0].DataSetReaders[0].DataSetReaderProperties = []*ua.KeyValuePair{
			{Key: &ua.QualifiedName{Name: "auth"}, Value: ua.MustVariant(ua.NewExtensionObject(brokerProps()[1]))}}
	}
	url := func(c *ua.PubSubConfiguration2DataType) {
		c.Connections[0].Address = ua.NewExtensionObject(&ua.NetworkAddressURLDataType{URL: "mqtts://u:" + brokerPassword + "@localhost"})
	}
	for _, tc := range []struct {
		profile, policy string
		mode            ua.MessageSecurityMode
		encrypted       bool
	}{
		{ua.TransportProfileUATCP, none, ua.MessageSecurityModeNone, false},
		{ua.TransportProfileUATCP, full, ua.MessageSecurityModeSign, false},
		{ua.TransportProfileHTTPS, none, ua.MessageSecurityModeNone, false},
		{ua.TransportProfileUATCP, full, ua.MessageSecurityModeSignAndEncrypt, true},
		{ua.TransportProfileHTTPS, full, ua.MessageSecurityModeSign, true},
	} {
		name := fmt.Sprintf("%s %s", tc.mode, tc.profile[len(tc.profile)-8:])
		c := secured(t, f.srv, tc.profile, tc.policy, tc.mode)
		want := ua.StatusBadSecurityModeInsufficient
		if tc.encrypted {
			want = ua.StatusOK
		}
		for i, mutate := range []func(*ua.PubSubConfiguration2DataType){password, nested} {
			require.Equal(t, want, call(c, fmt.Sprintf("P%d %s", i, name), mutate), name)
			if tc.encrypted {
				sc, _, err := uafx.CloseConnections(context.Background(), f.c, f.id(ctlID), []*ua.NodeID{f.endpointNamed(fmt.Sprintf("P%d %s", i, name))}, true)
				require.NoError(t, err)
				require.Equal(t, ua.StatusOK, sc)
				nextFXAudit(t, ch, ua.NewNumericNodeID(f.ns.Data, fxdataid.AuditUpdateMethodResultEventType))
			} else {
				require.Nil(t, f.endpointNamed(fmt.Sprintf("P%d %s", i, name)))
				require.Empty(t, pubsubIDs(f))
			}
		}
		if !tc.encrypted {
			require.Equal(t, want, call(c, "URL "+name, url))
		} else {
			require.NotEqual(t, ua.StatusBadSecurityModeInsufficient, call(c, "URL "+name, url))
		}
		// The client of this library does not send it.
		req := f.fullRequest("Client " + name)
		password(req.CommunicationConfigurations[0].PubSubConfiguration)
		if !tc.encrypted {
			_, err := uafx.EstablishConnections(context.Background(), c, f.id(ctlID), req)
			require.ErrorIs(t, err, ua.StatusBadSecurityModeInsufficient)
			require.NotContains(t, err.Error(), brokerPassword)
		}
	}
	require.Equal(t, ua.StatusOK, call(f.c, "Plain", func(c *ua.PubSubConfiguration2DataType) {
		c.Connections[0].ConnectionProperties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "password"}}}
	}), "a null value is none")
}

// file calls the Method name of ConnectionManagerConfiguration.
func (f *cmFX) file(t *testing.T, c *opcua.Client, name string, args ...any) *ua.CallMethodResult {
	t.Helper()
	in := make([]*ua.Variant, len(args))
	for i, a := range args {
		in[i] = ua.MustVariant(a)
	}
	return callRaw(t, c, ua.NewStringNodeID(f.ns.CM, "cm.File"), ua.NewStringNodeID(f.ns.CM, "cm.File."+name), in...)
}

// TestConnectionManagerFileChannel: the ConnectionManagerConfiguration with the
// password of a broker is read and written over an encrypted channel only, whatever
// the channel of the other calls of the Session was.
func TestConnectionManagerFileChannel(t *testing.T) {
	t.Parallel()
	f := newCMFX(t, fxserver.ConnectionManagerOptions{File: true}, testutil.EncryptedAs(appURI),
		server.HTTPSEndPoint("localhost", 0), server.TLSConfig(testutil.TLS(t).ServerConfig()),
		server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign))
	// The requests of https come over a channel that is not encrypted while moving is set, in
	// the same Session.
	var moving atomic.Bool
	for _, name := range []string{"Read", "Write", "CloseAndUpdate"} {
		f.srv.RegisterMethod(ua.NewStringNodeID(f.ns.CM, "cm.File"), ua.NewStringNodeID(f.ns.CM, "cm.File."+name),
			func(ctx context.Context, _, _ *ua.NodeID, in []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
				if moving.Load() {
					ctx = channelsec.NewContext(ctx, channelsec.Message(ua.MessageSecurityModeSign))
				}
				return fxserver.CMFileMethod(f.cm, name)(ctx, in)
			})
	}
	enc := secured(t, f.srv, ua.TransportProfileUATCP, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt)
	https := secured(t, f.srv, ua.TransportProfileHTTPS, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign)
	sign := secured(t, f.srv, ua.TransportProfileUATCP, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign)
	moved := func(name string, args ...any) ua.StatusCode {
		moving.Store(true)
		defer moving.Store(false)
		return f.file(t, https, name, args...).StatusCode
	}
	open := func(c *opcua.Client, mode uint8) uint32 {
		res := f.file(t, c, "Open", mode)
		require.Equal(t, ua.StatusOK, res.StatusCode)
		return res.OutputArguments[0].Value().(uint32)
	}
	content := func(props []*ua.KeyValuePair, names ...string) []byte {
		var sets []*uafx.ConnectionConfigurationSetConf
		for _, n := range names {
			c := cmConf(n)
			c.ConnectionConfigurationSetProperties = props
			sets = append(sets, c)
		}
		b, err := fxcm.EncodeFile(sets)
		require.NoError(t, err)
		return b
	}
	write := func(c *opcua.Client, data []byte, op uafx.ConnectionConfigurationSetOperation) ua.StatusCode {
		h := open(c, 0x06)
		require.Equal(t, ua.StatusOK, f.file(t, c, "Write", h, data).StatusCode)
		return f.file(t, c, "CloseAndUpdate", h, true, ua.ByteArray{byte(op)}).StatusCode
	}
	has := func(name string) bool {
		_, ok := f.m.Config(fxcm.SetKey{Folder: []string{"Plant"}, Name: name})
		return ok
	}

	// Without a credential it works over any channel, with it over an encrypted one.
	for i, c := range []*opcua.Client{f.c, sign} {
		require.Equal(t, ua.StatusOK, write(c, content(nil, fmt.Sprintf("None%d", i)), uafx.ElementAdd))
		require.Equal(t, ua.StatusBadSecurityModeInsufficient, write(c, content(brokerProps(), fmt.Sprintf("Secret%d", i)), uafx.ElementAdd))
		require.False(t, has(fmt.Sprintf("Secret%d", i)), "nothing added")
		h := open(c, 0x01)
		require.Equal(t, ua.StatusOK, f.file(t, c, "Read", h, int32(1<<20)).StatusCode)
		require.Equal(t, ua.StatusOK, f.file(t, c, "Close", h).StatusCode)
		require.Equal(t, 0, fxserver.CMFileSessions(f.cm))
	}
	// The same over another channel than Open.
	h := open(https, 0x06)
	require.Equal(t, ua.StatusOK, moved("Write", h, content(brokerProps(), "Moved")))
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, f.file(t, https, "CloseAndUpdate", h, true, ua.ByteArray{byte(uafx.ElementAdd)}).StatusCode)
	require.False(t, has("Moved"))
	require.Equal(t, 0, fxserver.CMFileSessions(f.cm), "what was written is forgotten with the handle")
	h = open(https, 0x06)
	require.Equal(t, ua.StatusOK, f.file(t, https, "Write", h, content(brokerProps(), "Moved")).StatusCode)
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, moved("CloseAndUpdate", h, true, ua.ByteArray{byte(uafx.ElementAdd)}))
	require.False(t, has("Moved"))
	// A handle that has written over it and is closed has no effect on the next.
	h = open(https, 0x06)
	require.Equal(t, ua.StatusOK, moved("Write", h, []byte{1}))
	require.Equal(t, ua.StatusOK, f.file(t, https, "Close", h).StatusCode)
	require.Equal(t, ua.StatusOK, write(enc, content(brokerProps(), "Encrypted"), uafx.ElementAdd))
	require.True(t, has("Encrypted"))
	require.Equal(t, ua.StatusOK, write(https, content(brokerProps(), "HTTPS"), uafx.ElementAdd))
	require.True(t, has("HTTPS"))

	// Now the file has one to read.
	for _, c := range []*opcua.Client{f.c, sign} {
		require.Equal(t, ua.StatusBadSecurityModeInsufficient, f.file(t, c, "Open", uint8(0x01)).StatusCode)
		require.Equal(t, ua.StatusOK, write(c, content(nil, "Line1"), uafx.ElementReplace), "a file without one")
	}
	h = open(https, 0x01)
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, moved("Read", h, int32(1<<20)))
	res := f.file(t, https, "Read", h, int32(1<<20))
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.Contains(t, string(res.OutputArguments[0].Value().([]byte)), brokerPassword)
	require.Equal(t, ua.StatusOK, f.file(t, https, "Close", h).StatusCode)
	assert.Equal(t, 0, fxserver.CMFileSessions(f.cm))

	// Content that cannot be made.
	require.ErrorIs(t, fxserver.CMFileOpen(f.cm, func(context.Context) ([]byte, error) { return nil, ua.StatusBadInternalError }), ua.StatusBadInternalError)
	require.Equal(t, 0, fxserver.CMFileSessions(f.cm))

	// Who may not write it has nothing to hide.
	viewer := f.client(t, "urn:test:viewer", false)
	h = open(viewer, 0x01)
	res = f.file(t, viewer, "Read", h, int32(1<<20))
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.NotContains(t, string(res.OutputArguments[0].Value().([]byte)), brokerPassword)
}
