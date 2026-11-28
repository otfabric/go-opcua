// SPDX-License-Identifier: MIT

package uamethod_test

import (
	"testing"

	"github.com/otfabric/go-opcua/ua"
)

// FuzzUnpack: the arguments of a call come from a peer; Unpack of every
// contract checks them without panicking, and what it accepts packs to
// arguments it accepts again.
func FuzzUnpack(f *testing.F) {
	for _, a := range filled() {
		b, err := ua.Encode(a.Pack())
		if err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		var vs []*ua.Variant
		if _, err := ua.Decode(b, &vs); err != nil {
			return
		}
		for _, a := range filled() {
			x := fresh(a)
			if x.Unpack(vs) != nil {
				continue
			}
			if err := fresh(a).Unpack(x.Pack()); err != nil {
				t.Fatalf("%T: %v", x, err)
			}
		}
	})
}

// FuzzUnpackArguments: UnpackArguments of a contract that NewMethod made
// checks the arguments of a peer without panicking, and what it accepts
// PackArguments packs to arguments it accepts again.
func FuzzUnpackArguments(f *testing.F) {
	for _, x := range []*modelArgs{{Name: "n"}, {Ranges: []*ua.Range{{Low: 1}, nil}, Nodes: []*ua.NodeID{nil}}} {
		vs, err := modelMethod.PackArguments(false, x.values()...)
		if err != nil {
			f.Fatal(err)
		}
		b, err := ua.Encode(vs)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		var vs []*ua.Variant
		if _, err := ua.Decode(b, &vs); err != nil {
			return
		}
		var x modelArgs
		if modelMethod.UnpackArguments(false, vs, x.ptrs()...) != nil {
			return
		}
		again, err := modelMethod.PackArguments(false, x.values()...)
		if err != nil {
			t.Fatal(err)
		}
		var y modelArgs
		if err := modelMethod.UnpackArguments(false, again, y.ptrs()...); err != nil {
			t.Fatal(err)
		}
	})
}
