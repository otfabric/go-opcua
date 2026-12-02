// SPDX-License-Identifier: MIT

package ua

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestDecodedBytesAreCopies: what a decoder returns does not share memory with
// the message, so that a value that is kept does not keep the message alive
// and does not change when the buffer is reused.
func TestDecodedBytesAreCopies(t *testing.T) {
	overwrite := func(b []byte) {
		for i := range b {
			b[i] = 0xEE
		}
	}

	t.Run("ByteString", func(t *testing.T) {
		w := NewBuffer(nil)
		w.WriteByteString([]byte{1, 2, 3})
		msg := w.Bytes()
		got := NewBuffer(msg).ReadBytes()
		overwrite(msg)
		require.Equal(t, []byte{1, 2, 3}, got)
	})

	t.Run("ByteString NodeId", func(t *testing.T) {
		msg, err := NewByteStringNodeID(1, []byte{4, 5, 6}).Encode()
		require.NoError(t, err)
		n := new(NodeID)
		_, err = n.Decode(msg)
		require.NoError(t, err)
		overwrite(msg)
		require.Equal(t, []byte{4, 5, 6}, n.bid)
	})

	t.Run("Guid", func(t *testing.T) {
		g := &GUID{Data1: 1, Data2: 2, Data3: 3, Data4: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
		msg, err := g.Encode()
		require.NoError(t, err)
		got := new(GUID)
		_, err = got.Decode(msg)
		require.NoError(t, err)
		overwrite(msg)
		require.Equal(t, []byte{1, 2, 3, 4, 5, 6, 7, 8}, got.Data4)
	})

	t.Run("ByteString field of a structure", func(t *testing.T) {
		x := &X509IdentityToken{PolicyID: "x", CertificateData: []byte{7, 8, 9}}
		msg, err := Encode(x)
		require.NoError(t, err)
		got := new(X509IdentityToken)
		_, err = Decode(msg, got)
		require.NoError(t, err)
		overwrite(msg)
		require.Equal(t, []byte{7, 8, 9}, got.CertificateData)
	})

	t.Run("ByteString Variant", func(t *testing.T) {
		msg, err := MustVariant([]byte{10, 11}).Encode()
		require.NoError(t, err)
		v := new(Variant)
		_, err = v.Decode(msg)
		require.NoError(t, err)
		overwrite(msg)
		require.True(t, bytes.Equal([]byte{10, 11}, v.Value().([]byte)))
	})
}

func TestDecodedStringIsCopy(t *testing.T) {
	w := NewBuffer(nil)
	w.WriteString("abc")
	msg := w.Bytes()
	got := NewBuffer(msg).ReadString()
	for i := range msg {
		msg[i] = 'z'
	}
	require.Equal(t, "abc", got)
}
