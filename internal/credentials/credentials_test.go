// SPDX-License-Identifier: MIT

package credentials

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

func kv(name string, v any) *ua.KeyValuePair {
	return &ua.KeyValuePair{Key: &ua.QualifiedName{Name: name}, Value: ua.MustVariant(v)}
}

func addr(u string) *ua.ExtensionObject {
	return ua.NewExtensionObject(&ua.NetworkAddressURLDataType{URL: u})
}

func TestIn(t *testing.T) {
	t.Parallel()
	conn := func(props ...*ua.KeyValuePair) *ua.PubSubConnectionDataType {
		return &ua.PubSubConnectionDataType{ConnectionProperties: props, Address: addr("mqtt://broker:1883")}
	}
	xml := ua.XMLElement("<Key>PassWord</Key>")
	deep := ua.MustVariant("x")
	for range maxDepth {
		deep = ua.MustVariant([]*ua.Variant{deep})
	}
	for name, tc := range map[string]struct {
		v    any
		want bool
	}{
		"nil":                           {nil, false},
		"nil pointer":                   {(*ua.PubSubConnectionDataType)(nil), false},
		"none":                          {conn(kv("username", "u"), kv("keep-alive", "1")), false},
		"password":                      {conn(kv("username", "u"), kv("Password", "p")), true},
		"a secret":                      {conn(kv("clientSECRET", []byte("p"))), true},
		"null value":                    {conn(kv("password", nil)), false},
		"no Variant":                    {conn(&ua.KeyValuePair{Key: &ua.QualifiedName{Name: "password"}}), false},
		"no key":                        {conn(&ua.KeyValuePair{Value: ua.MustVariant("password")}), false},
		"empty value":                   {conn(kv("password", "")), true},
		"nil pair":                      {conn(nil), false},
		"in a property":                 {conn(kv("auth", ua.NewExtensionObject(kv("password", "p")))), true},
		"in an array of Variants":       {conn(kv("auth", []*ua.Variant{ua.MustVariant(1.0), ua.MustVariant(ua.NewExtensionObject(kv("password", "p")))})), true},
		"group":                         {&ua.PubSubConnectionDataType{WriterGroups: []*ua.WriterGroupDataType{nil, {GroupProperties: []*ua.KeyValuePair{kv("password", "p")}}}}, true},
		"reader":                        {&ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{{ReaderGroups: []*ua.ReaderGroupDataType{{DataSetReaders: []*ua.DataSetReaderDataType{{DataSetReaderProperties: []*ua.KeyValuePair{kv("password", "p")}}}}}}}}, true},
		"of the configuration":          {&ua.PubSubConfiguration2DataType{ConfigurationProperties: []*ua.KeyValuePair{kv("password", "p")}}, true},
		"by value":                      {ua.PubSubConnectionDataType{ConnectionProperties: []*ua.KeyValuePair{kv("password", "p")}}, true},
		"arguments":                     {[]*ua.Variant{nil, ua.MustVariant(ua.NewExtensionObject(conn(kv("password", "p"))))}, true},
		"arguments without":             {[]*ua.Variant{ua.MustVariant("password"), ua.MustVariant(ua.NewExtensionObject(conn()))}, false},
		"URL":                           {&ua.PubSubConnectionDataType{Address: addr("mqtt://u:p@broker")}, true},
		"URL user":                      {&ua.PubSubConnectionDataType{Address: addr("mqtt://u@broker")}, false},
		"opaque":                        {ua.MustVariant(&ua.ExtensionObject{RawBody: []byte("\x08\x00\x00\x00Password\x01")}), true},
		"opaque secret":                 {&ua.ExtensionObject{RawBody: []byte("my-secret")}, true},
		"opaque without":                {&ua.ExtensionObject{RawBody: []byte{1, 2}}, false},
		"null object":                   {ua.NewExtensionObject(nil), false},
		"encoded body":                  {&ua.ExtensionObject{Value: []byte("password")}, true},
		"XML body":                      {&ua.ExtensionObject{Value: xml}, true},
		"XML body, pointer":             {&ua.ExtensionObject{Value: &xml}, true},
		"XML body, nil":                 {&ua.ExtensionObject{Value: (*ua.XMLElement)(nil)}, false},
		"of a field":                    {&ua.PublishedDataSetDataType{DataSetMetaData: &ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{{Properties: []*ua.KeyValuePair{kv("password", "p")}}}}}, false},
		"an interface":                  {[]any{kv("password", "p")}, true},
		"deeper than it is looked into": {deep, true},
	} {
		require.Equal(t, tc.want, In(tc.v), name)
		require.Equal(t, tc.want, In("x", tc.v), name)
		err := Send(struct{}{}, "AddConnection", tc.v)
		if !tc.want {
			require.NoError(t, err, name)
			continue
		}
		require.ErrorIs(t, err, ErrNotEncrypted, name)
	}
}

func TestClear(t *testing.T) {
	t.Parallel()
	xml := ua.XMLElement("<password>p</password>")
	make := func() *ua.PubSubConfiguration2DataType {
		return &ua.PubSubConfiguration2DataType{
			ConfigurationProperties: []*ua.KeyValuePair{nil, kv("password", "top"), kv("line", "7")},
			Connections: []*ua.PubSubConnectionDataType{nil, {
				Name: "c", Address: addr("mqtt://u:pw@broker:1883/x"),
				ConnectionProperties: []*ua.KeyValuePair{
					kv("password", "conn"),
					kv("auth", []*ua.Variant{ua.MustVariant(ua.NewExtensionObject(kv("secret", "nested")))}),
					kv("opaque", &ua.ExtensionObject{RawBody: []byte("password=raw")}),
					kv("bytes", &ua.ExtensionObject{Value: []byte("password=raw")}),
					kv("xml", &ua.ExtensionObject{Value: &xml}),
					kv("other", &ua.ExtensionObject{RawBody: []byte{1}}),
				},
			}},
		}
	}
	c := make()
	require.True(t, In(c))
	Clear(c)
	require.False(t, In(c))
	require.Equal(t, "top", make().ConfigurationProperties[1].Value.Value())
	require.Nil(t, c.ConfigurationProperties[1].Value.Value())
	require.Equal(t, "7", c.ConfigurationProperties[2].Value.Value())
	require.Equal(t, "mqtt://u@broker:1883/x", c.Connections[1].Address.Value.(*ua.NetworkAddressURLDataType).URL)
	props := c.Connections[1].ConnectionProperties
	require.Equal(t, "password", props[0].Key.Name)
	require.Equal(t, []byte{1}, props[5].Value.Value().(*ua.ExtensionObject).RawBody)

	field := &ua.FieldMetaData{Properties: []*ua.KeyValuePair{kv("password", "p")}}
	Clear(field)
	require.Equal(t, "p", field.Properties[0].Value.Value())
	s := []any{kv("password", "p"), (*ua.KeyValuePair)(nil)}
	Clear(s)
	require.False(t, In(s))
	deep := ua.MustVariant("x")
	for range maxDepth + 1 {
		deep = ua.MustVariant([]*ua.Variant{deep})
	}
	Clear(deep)
}

func TestURL(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":                           "",
		"broker":                     "broker",
		"mqtt://broker:1883":         "mqtt://broker:1883",
		"mqtt://u@broker:1883":       "mqtt://u@broker:1883",
		"mqtt://u:@broker:1883":      "mqtt://u:@broker:1883",
		"mqtt://u:p@broker:1883":     "mqtt://u@broker:1883",
		"mqtt://:p@broker":           "mqtt://@broker",
		"mqtt://u:p@q@broker/t?x#y":  "mqtt://u@broker/t?x#y",
		"mqtt://u:p/q@broker":        "mqtt://u@broker",
		"mqtt://u:p%zz w@broker":     "mqtt://u@broker",
		"opc.eth://00-00-5E-00-53-0": "opc.eth://00-00-5E-00-53-0",
		"mqtt://broker/a@b":          "mqtt://broker/a@b",
	} {
		require.Equal(t, want, URL(in), in)
	}
}

func TestURLError(t *testing.T) {
	t.Parallel()
	_, err := url.Parse(strings.Join([]string{"mqtt://u:p%zz w", "broker"}, "@"))
	require.Error(t, err)
	require.NotContains(t, URLError(fmt.Errorf("x: %w", err)).Error(), "zz")
	other := errors.New("x")
	require.Equal(t, other, URLError(other))
	require.NoError(t, URLError(nil))
}

type channel bool

func (c channel) ChannelEncrypted() bool { return bool(c) }

func TestSend(t *testing.T) {
	t.Parallel()
	require.NoError(t, Send(channel(true), "M", kv("password", "p")))
	require.NoError(t, Send(channel(false), "M", kv("user", "p")))
	err := Send(channel(false), "M", kv("password", "topsecretvalue"))
	require.ErrorIs(t, err, ua.StatusBadSecurityModeInsufficient)
	require.ErrorContains(t, err, "M with a credential was not called")
	require.NotContains(t, err.Error(), "topsecretvalue")
	require.ErrorContains(t, Encrypted(struct{}{}, "M"), "has no method ChannelEncrypted")
}

func TestCloneIdentity(t *testing.T) {
	require.Nil(t, CloneIdentity(nil))
	for _, tok := range []ua.IdentityToken{
		&ua.AnonymousIdentityToken{PolicyID: "a"},
		&ua.UserNameIdentityToken{PolicyID: "u", UserName: "bob", Password: []byte("pw"), EncryptionAlgorithm: "e"},
		&ua.X509IdentityToken{PolicyID: "x", CertificateData: []byte{1, 2}},
		&ua.IssuedIdentityToken{PolicyID: "i", TokenData: []byte{3}, EncryptionAlgorithm: "e"},
	} {
		c := CloneIdentity(tok)
		require.Equal(t, tok, c)
		require.NotSame(t, tok, c)
		switch x := c.(type) {
		case *ua.UserNameIdentityToken:
			x.Password[0] = 'X'
			require.Equal(t, []byte("pw"), tok.(*ua.UserNameIdentityToken).Password)
		case *ua.X509IdentityToken:
			x.CertificateData[0] = 9
			require.Equal(t, []byte{1, 2}, tok.(*ua.X509IdentityToken).CertificateData)
		case *ua.IssuedIdentityToken:
			x.TokenData[0] = 9
			require.Equal(t, []byte{3}, tok.(*ua.IssuedIdentityToken).TokenData)
		}
	}
	for _, tok := range []ua.IdentityToken{(*ua.AnonymousIdentityToken)(nil), (*ua.UserNameIdentityToken)(nil), (*ua.X509IdentityToken)(nil), (*ua.IssuedIdentityToken)(nil)} {
		require.Equal(t, tok, CloneIdentity(tok))
	}
	other := &otherToken{}
	require.Same(t, other, CloneIdentity(other))
}

type otherToken struct{}

func (*otherToken) SetPolicyID(string) {}
