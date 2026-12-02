// SPDX-License-Identifier: MIT

// Package credentials finds the inline credentials of a PubSub configuration, such
// as the password of a broker, wherever they are nested in what is configured: the
// arguments of a Method, the structures of a file. They need an encrypted channel and
// are in no audit event, error or log.
//
// OPC UA names no Property for them: they are in properties whose meaning the
// transport defines (OPC 10000-14 §9.1.4), which is why they are known by the name.
package credentials

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"strings"

	"github.com/otfabric/go-opcua/ua"
)

// maxDepth of a value that is looked into: deeper ones are taken to have credentials.
// It is above that of what a decoder accepts.
const maxDepth = 400

// Key reports whether the property name is for a secret: it contains "password" or
// "secret", in upper or lower case.
func Key(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "password") || strings.Contains(n, "secret")
}

// In reports whether one of vs carries a credential, at any depth:
//   - a KeyValuePair whose key names a secret (Key) and that has a value;
//   - a network address whose URL has a password in its user information;
//   - a body the library has no structure for that has the name of a secret in it.
//
// The properties of a FieldMetaData are none: they describe the field of a DataSet, and
// a Publisher sends them to everybody.
func In(vs ...any) bool {
	for _, v := range vs {
		if in(reflect.ValueOf(v), 0) {
			return true
		}
	}
	return false
}

func in(v reflect.Value, depth int) bool {
	if depth > maxDepth {
		return true
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return false
		}
		switch x := v.Interface().(type) {
		case *ua.Variant:
			return in(reflect.ValueOf(x.Value()), depth+1)
		case *ua.ExtensionObject:
			if x.Value == nil {
				return named(x.RawBody)
			}
			switch b := x.Value.(type) {
			case []byte:
				return named(b)
			case ua.XMLElement:
				return named([]byte(b))
			case *ua.XMLElement:
				return b != nil && named([]byte(*b))
			}
			return in(reflect.ValueOf(x.Value), depth+1)
		case *ua.KeyValuePair:
			if x.Key != nil && Key(x.Key.Name) {
				return x.Value != nil && x.Value.Value() != nil
			}
		case *ua.NetworkAddressURLDataType:
			return URL(x.URL) != x.URL
		case *ua.FieldMetaData:
			return false
		}
		return in(v.Elem(), depth+1)
	case reflect.Interface:
		return in(v.Elem(), depth+1)
	case reflect.Slice:
		for i := range v.Len() {
			if in(v.Index(i), depth+1) {
				return true
			}
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() && in(v.Field(i), depth+1) {
				return true
			}
		}
	default:
	}
	return false
}

func named(body []byte) bool {
	b := bytes.ToLower(body)
	return bytes.Contains(b, []byte("password")) || bytes.Contains(b, []byte("secret"))
}

// Clear sets the credentials in v, which is a pointer or has pointers, to null, and
// removes the passwords of its URLs. Bodies that cannot be looked into and may have
// credentials become null.
func Clear(v any) { clearValue(reflect.ValueOf(v), 0) }

func clearValue(v reflect.Value, depth int) {
	if depth > maxDepth {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		switch x := v.Interface().(type) {
		case *ua.Variant:
			clearValue(reflect.ValueOf(x.Value()), depth+1)
			return
		case *ua.ExtensionObject:
			if clearable(x.Value) {
				clearValue(reflect.ValueOf(x.Value), depth+1)
			} else if In(x) {
				*x = *ua.NewExtensionObject(nil)
			}
			return
		case *ua.KeyValuePair:
			if x.Key != nil && Key(x.Key.Name) {
				x.Value = ua.MustVariant(nil)
				return
			}
		case *ua.NetworkAddressURLDataType:
			x.URL = URL(x.URL)
		case *ua.FieldMetaData:
			return
		}
		clearValue(v.Elem(), depth+1)
	case reflect.Interface:
		clearValue(v.Elem(), depth+1)
	case reflect.Slice:
		for i := range v.Len() {
			clearValue(v.Index(i), depth+1)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				clearValue(v.Field(i), depth+1)
			}
		}
	default:
	}
}

// clearable reports whether the value of an ExtensionObject is a structure whose
// fields can be set.
func clearable(v any) bool {
	return reflect.ValueOf(v).Kind() == reflect.Pointer && reflect.TypeOf(v).Elem().Kind() == reflect.Struct
}

// URL returns the URL s without the password of its user information. It need not be
// a valid one.
func URL(s string) string {
	start := strings.Index(s, "//")
	if start < 0 {
		return s
	}
	start += 2
	end := len(s)
	if i := strings.IndexAny(s[start:], "/?#"); i >= 0 {
		end = start + i
	}
	at := strings.LastIndexByte(s[start:end], '@')
	if at < 0 {
		// A password with one of the delimiters, which is not one.
		if at = strings.LastIndexByte(s[start:], '@'); at < 0 {
			return s
		}
	}
	colon := strings.IndexByte(s[start:start+at], ':')
	if colon < 0 || colon == at-1 {
		return s
	}
	return s[:start+colon] + s[start+at:]
}

// URLError returns err, which is of the parse of a URL, without that URL.
func URLError(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		// The text of the parser has parts of the URL in quotes.
		return errors.New("the URL is not valid")
	}
	return err
}

// ErrNotEncrypted is the error of a call that was not made: see uamethod.ErrNotEncrypted.
var ErrNotEncrypted = fmt.Errorf("the channel is not encrypted, connect to a SignAndEncrypt endpoint, or over opc.https with a security policy other than None: %w",
	ua.StatusBadSecurityModeInsufficient)

// Channel is a client that knows whether its channel is encrypted: *opcua.Client is
// one.
type Channel interface{ ChannelEncrypted() bool }

// Send checks that vs may be sent with the client c in a call of what: they have no
// credentials (In), or the channel of c is encrypted. A client that does not tell is
// not.
func Send(c any, what string, vs ...any) error {
	if !In(vs...) {
		return nil
	}
	return Encrypted(c, what+" with a credential")
}

// Encrypted checks that the channel of c is encrypted, for a call of what.
func Encrypted(c any, what string) error {
	ch, ok := c.(Channel)
	switch {
	case !ok:
		return fmt.Errorf("%s was not called: the client %T has no method ChannelEncrypted that tells whether its channel is encrypted: %w", what, c, ErrNotEncrypted)
	case !ch.ChannelEncrypted():
		return fmt.Errorf("%s was not called: %w", what, ErrNotEncrypted)
	}
	return nil
}

// CloneIdentity returns a copy of tok that shares no memory with it, for a
// decision of the application that must not change the identity token the
// server keeps: the user identity tokens of OPC 10000-4 §7.41. Another type is
// returned as it is; nil is nil.
func CloneIdentity(tok ua.IdentityToken) ua.IdentityToken {
	switch t := tok.(type) {
	case *ua.AnonymousIdentityToken:
		if t == nil {
			return t
		}
		c := *t
		return &c
	case *ua.UserNameIdentityToken:
		if t == nil {
			return t
		}
		c := *t
		c.Password = bytes.Clone(t.Password)
		return &c
	case *ua.X509IdentityToken:
		if t == nil {
			return t
		}
		c := *t
		c.CertificateData = bytes.Clone(t.CertificateData)
		return &c
	case *ua.IssuedIdentityToken:
		if t == nil {
			return t
		}
		c := *t
		c.TokenData = bytes.Clone(t.TokenData)
		return &c
	}
	return tok
}
