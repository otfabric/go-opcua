// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"testing"
	"time"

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

// newJSONFixture is newDynFixture with the UA JSON mappings: the URL of each
// transport profile and the options of its clients.
func newJSONFixture(t *testing.T) (f *dynFixture, urls map[string]string, opts func(profile string) []Option) {
	t.Helper()
	ts := httptest.NewTLSServer(nil)
	cleanup.Register(t, ts.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	f = newDynFixture(t, 2, nil, server.EnableUAJSON(),
		server.HTTPSEndPoint("127.0.0.1", 0), server.WebSocketEndPoint("127.0.0.1", 0),
		server.TLSConfig(&tls.Config{Certificates: ts.TLS.Certificates, MinVersion: tls.VersionTLS12}))
	urls = map[string]string{}
	for _, u := range f.srv.URLs() {
		switch ua.TransportProfileForURL(u) {
		case ua.TransportProfileHTTPS:
			urls[ua.TransportProfileHTTPSJSON] = u
		case ua.TransportProfileWSS:
			urls[ua.TransportProfileWSSJSON] = u
		}
	}
	require.Len(t, urls, 2)
	return f, urls, func(profile string) []Option {
		return []Option{TransportProfile(profile), TLSConfig(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})}
	}
}

// OPC 10000-6 §5.4.2.16 and §5.4.6: the JSON bodies of a server with the UA JSON
// mappings are decoded with the DataTypeDefinition.
func TestDynamicTypeDecoding_JSON(t *testing.T) {
	f, urls, clientOpts := newJSONFixture(t)
	set := func(n uint32, v any) {
		t.Helper()
		require.NoError(t, f.srv.Node(f.id(n)).SetAttribute(ua.AttributeIDValue, server.DataValueFromValue(ua.MustVariant(v))))
	}
	set(dynVarOuter, jsonEO(f.id(dynInner), &jsonInner{1, "one"}))
	set(dynVarArray, []*ua.ExtensionObject{jsonEO(f.id(dynInner), &jsonInner{2, "two"}), jsonEO(f.id(dynDerived), &jsonDerived{3})})
	set(dynVarUnknown, jsonEO(f.id(9999), &jsonInner{}))
	set(dynVarHolder, jsonEO(f.id(dynHolder), &jsonHolder{jsonEO(f.id(dynDerived), &jsonDerived{77})}))

	for profile, url := range urls {
		t.Run(profile, func(t *testing.T) {
			ctx := context.Background()
			opts := clientOpts(profile)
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
			require.False(t, c.ChannelEncrypted(), "the SecurityPolicy None")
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

// jsonTypes does not wait for a resolution it is part of, waits for another
// one only as long as the request allows, and asks the server nothing
// without a session.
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

	// Another resolution holds the gate: the request ends before it is
	// free, and the DataType stays unresolved.
	d := c.dynamic()
	require.NoError(t, d.acquire(ctx))
	short, cancelShort := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancelShort()
	require.Nil(t, c.jsonTypes(short, f.id(dynHolder)).Type(f.id(dynHolder)))
	d.release()

	require.NoError(t, c.Close(ctx))
	require.NotNil(t, c.jsonTypes(ctx, inner).Type(inner))
	require.Nil(t, c.jsonTypes(ctx, f.id(dynHolder)).Type(f.id(dynHolder)))
	// Without a session it does not wait for a resolution in progress.
	require.NoError(t, d.acquire(ctx))
	require.NotNil(t, c.jsonTypes(ctx, inner).Type(inner))
	d.release()
}

// OPC 10000-6 §5.4.2.16 Table 40: the UaTypeId of a body in UA Binary is the NodeId
// of the DataType. In UA Binary the TypeId is that of the encoding (§5.2.2.15), on
// every side.
func TestDynamicTypeDecoding_JSONTypeID(t *testing.T) {
	f, urls, clientOpts := newJSONFixture(t)
	ctx := context.Background()
	node := f.srv.Node(f.id(dynVarOuter))
	for _, attr := range []ua.AttributeID{ua.AttributeIDAccessLevel, ua.AttributeIDUserAccessLevel} {
		require.NoError(t, node.SetAttribute(attr, server.DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead|ua.AccessLevelTypeCurrentWrite))))
	}
	encoding := f.id(dynOuter + dynEncoding).String()
	binary := dynClient(t, f.url)
	// stored is the value of the server over opc.tcp.
	stored := func(t *testing.T) *ua.ExtensionObject {
		t.Helper()
		dv, err := binary.ReadValue(ctx, f.id(dynVarOuter))
		require.NoError(t, err)
		eo := dv.Value.Value().(*ua.ExtensionObject)
		require.Equal(t, encoding, eo.TypeID.NodeID.String())
		require.Equal(t, f.outer, eo.RawBody)
		return eo
	}
	for profile, url := range urls {
		t.Run(profile, func(t *testing.T) {
			read := func(c *Client, n uint32) (*ua.DataValue, *ua.ExtensionObject) {
				t.Helper()
				dv, err := c.ReadValue(ctx, f.id(n))
				require.NoError(t, err)
				return dv, dv.Value.Value().(*ua.ExtensionObject)
			}
			write := func(c *Client, eo *ua.ExtensionObject) {
				t.Helper()
				require.NoError(t, node.SetAttribute(ua.AttributeIDValue, server.DataValueFromValue(ua.MustVariant(rawEO(f.id(dynOuter+dynEncoding), []byte{0})))))
				res, err := c.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: f.id(dynVarOuter), AttributeID: ua.AttributeIDValue,
					Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(eo)}}}})
				require.NoError(t, err)
				require.Equal(t, []ua.StatusCode{ua.StatusGood}, res.Results)
				stored(t)
			}

			c := dynClient(t, url, append(clientOpts(profile), DynamicTypeDecoding(true))...)
			_, eo := read(c, dynVarOuter)
			f.checkOuter(t, eo)
			require.Equal(t, encoding, eo.TypeID.NodeID.String())
			write(c, eo) // a DynamicStructure

			// Without the option the body stays, with the DataType.
			c = dynClient(t, url, clientOpts(profile)...)
			dv, eo := read(c, dynVarOuter)
			require.Equal(t, f.id(dynOuter).String(), eo.TypeID.NodeID.String())
			require.NoError(t, c.DecodeExtensionObjects(ctx, dv))
			f.checkOuter(t, eo)
			require.Equal(t, encoding, eo.TypeID.NodeID.String())
			// It is known now.
			_, eo = read(c, dynVarOuter)
			require.Equal(t, encoding, eo.TypeID.NodeID.String())
			write(c, rawEO(f.id(dynOuter+dynEncoding), f.outer))

			// The DataType of a raw body becomes the encoding, and the encoding
			// itself is taken too.
			c = dynClient(t, url, clientOpts(profile)...)
			write(c, rawEO(f.id(dynOuter), f.outer))
			write(c, rawEO(f.id(dynOuter+dynEncoding), f.outer))

			// Neither a DataType nor an encoding.
			dv, _ = read(c, dynVarUnknown)
			for range 2 {
				require.ErrorIs(t, c.DecodeExtensionObjects(ctx, dv), ua.StatusBadDataTypeIDUnknown)
			}
		})
	}
}

// jsonEncodings has the types of the namespace table of the session.
func TestJSONEncodings(t *testing.T) {
	f := newDynFixture(t, 1, nil)
	ctx := context.Background()
	c := dynClient(t, f.url)
	e := c.cfg.sechan.JSONEncodings
	inner, enc := f.id(dynInner), f.id(dynInner+dynEncoding)
	require.Nil(t, e.DataTypeOf(enc))
	require.Nil(t, e.EncodingOf(inner, ua.ExtensionObjectBinary))

	require.NoError(t, c.LoadDataTypes(ctx, inner, f.id(dynMode)))
	require.Equal(t, inner.String(), e.DataTypeOf(enc).String())
	require.Equal(t, enc.String(), e.EncodingOf(inner, ua.ExtensionObjectBinary).String())
	// A DataTypeDefinition has the Default Binary encoding only.
	require.Nil(t, e.EncodingOf(inner, ua.ExtensionObjectXML))
	require.Nil(t, e.EncodingOf(f.id(dynMode), ua.ExtensionObjectBinary))

	// Those of another namespace table are not used.
	d := c.dynamic()
	d.current.Store(&dynamicView{[]string{"urn:other"}, d.current.Load().view})
	require.Nil(t, e.DataTypeOf(enc))
	require.Nil(t, e.EncodingOf(inner, ua.ExtensionObjectBinary))
}
