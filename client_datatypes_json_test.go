// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"testing"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// The Go types of the values the server has no binary body for: they go over the
// UA JSON mappings as JSON bodies.
type (
	jsonInner struct {
		A int32
		B string
	}
	jsonDerived struct{ X int32 }
	jsonHolder  struct{ P *ua.ExtensionObject }
)

// jsonEO is an ExtensionObject with a JSON body of the DataType.
func jsonEO(dataType *ua.NodeID, v any) *ua.ExtensionObject {
	return &ua.ExtensionObject{TypeID: &ua.ExpandedNodeID{NodeID: dataType}, EncodingMask: ua.ExtensionObjectBinary, Value: v}
}

// OPC 10000-6 §5.4.2.16 and §5.4.6: the JSON bodies of a server with the UA JSON
// mappings are decoded with the DataTypeDefinition.
func TestDynamicTypeDecoding_JSON(t *testing.T) {
	ts := httptest.NewTLSServer(nil)
	cleanup.Register(t, ts.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	f := newDynFixture(t, 2, nil, server.EnableUAJSON(),
		server.HTTPSEndPoint("127.0.0.1", 0), server.WebSocketEndPoint("127.0.0.1", 0),
		server.TLSConfig(&tls.Config{Certificates: ts.TLS.Certificates, MinVersion: tls.VersionTLS12}))
	set := func(n uint32, v any) {
		t.Helper()
		require.NoError(t, f.srv.Node(f.id(n)).SetAttribute(ua.AttributeIDValue, server.DataValueFromValue(ua.MustVariant(v))))
	}
	set(dynVarOuter, jsonEO(f.id(dynInner), &jsonInner{1, "one"}))
	set(dynVarArray, []*ua.ExtensionObject{jsonEO(f.id(dynInner), &jsonInner{2, "two"}), jsonEO(f.id(dynDerived), &jsonDerived{3})})
	set(dynVarUnknown, jsonEO(f.id(9999), &jsonInner{}))
	set(dynVarHolder, jsonEO(f.id(dynHolder), &jsonHolder{jsonEO(f.id(dynDerived), &jsonDerived{77})}))

	urls := map[string]string{}
	for _, u := range f.srv.URLs() {
		switch ua.TransportProfileForURL(u) {
		case ua.TransportProfileHTTPS:
			urls[ua.TransportProfileHTTPSJSON] = u
		case ua.TransportProfileWSS:
			urls[ua.TransportProfileWSSJSON] = u
		}
	}
	require.Len(t, urls, 2)
	for profile, url := range urls {
		t.Run(profile, func(t *testing.T) {
			ctx := context.Background()
			opts := []Option{TransportProfile(profile), TLSConfig(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})}
			read := func(c *Client, n uint32) (any, error) {
				v, err := c.Node(f.id(n)).Value(ctx)
				if err != nil {
					return nil, err
				}
				return v.Value(), nil
			}

			// Without the option the response cannot be decoded.
			_, err := read(dynClient(t, url, opts...), dynVarOuter)
			require.ErrorIs(t, err, ua.StatusBadDecodingError)

			c := dynClient(t, url, append(opts, DynamicTypeDecoding(true))...)
			require.True(t, c.SecureChannel().IsJSON())
			v, err := read(c, dynVarOuter)
			require.NoError(t, err)
			require.Equal(t, []any{int32(1), "one"}, v.(*ua.ExtensionObject).Value.(*ua.DynamicStructure).Fields)
			v, err = read(c, dynVarArray)
			require.NoError(t, err)
			arr := v.([]*ua.ExtensionObject)
			require.Equal(t, []any{int32(2), "two"}, arr[0].Value.(*ua.DynamicStructure).Fields)
			require.Equal(t, []any{int32(3)}, arr[1].Value.(*ua.DynamicStructure).Fields)
			v, err = read(c, dynVarHolder)
			require.NoError(t, err)
			p := v.(*ua.ExtensionObject).Value.(*ua.DynamicStructure).Fields[0].(*ua.ExtensionObject)
			require.Equal(t, []any{int32(77)}, p.Value.(*ua.DynamicStructure).Fields)

			// A DataType the server does not know is not asked for again.
			for range 2 {
				_, err = read(c, dynVarUnknown)
				require.ErrorIs(t, err, ua.StatusBadDecodingError)
			}
			d := c.dynamic()
			d.mu.Lock()
			require.Len(t, d.unknown, 1)
			d.mu.Unlock()
			// The client is still connected.
			_, err = read(c, dynVarOuter)
			require.NoError(t, err)
		})
	}
}

// jsonTypes does not wait for a resolution it is part of, and asks the server
// nothing without a session.
func TestDynamicTypeDecoding_JSONTypes(t *testing.T) {
	f := newDynFixture(t, 1, nil)
	ctx := context.Background()
	c := dynClient(t, f.url, DynamicTypeDecoding(true))
	require.NotNil(t, c.cfg.sechan.JSONTypes)
	require.Nil(t, dynClient(t, f.url).cfg.sechan.JSONTypes)
	inner := f.id(dynInner)

	require.Nil(t, c.jsonTypes(context.WithValue(ctx, resolvingKey{}, true), inner))

	// A request that ended: the DataType is not recorded as unknown.
	ended, cancel := context.WithCancel(ctx)
	cancel()
	require.NotNil(t, c.jsonTypes(ended, inner))
	require.Empty(t, c.dynamic().unknown)

	require.NotNil(t, c.jsonTypes(ctx, inner).Type(inner))
	require.Nil(t, c.jsonTypes(ctx, f.id(9999)).Type(f.id(9999)))
	require.NotNil(t, c.jsonTypes(ctx, inner).Type(inner))

	require.NoError(t, c.Close(ctx))
	require.NotNil(t, c.jsonTypes(ctx, inner).Type(inner))
	require.Nil(t, c.jsonTypes(ctx, f.id(dynHolder)).Type(f.id(dynHolder)))
	d := c.dynamic()
	d.mu.Lock()
	require.Nil(t, c.jsonTypes(ctx, inner))
	d.mu.Unlock()
}
