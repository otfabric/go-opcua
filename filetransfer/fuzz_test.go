// SPDX-License-Identifier: MIT

package filetransfer_test

import (
	"context"
	"errors"
	"testing"

	"github.com/otfabric/go-opcua/filetransfer"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// FuzzReadAll: whatever a server answers to Read, as output arguments of any
// type and number, ReadAll returns at most limit bytes and closes the handle
// it opened.
func FuzzReadAll(f *testing.F) {
	f.Add([]byte{0x01, 0x00, 0x00, 0x00, 0x0f, 0x03, 0x00, 0x00, 0x00, 'a', 'b', 'c'}, uint16(10))
	f.Add([]byte{0x01, 0x00, 0x00, 0x00, 0x0f, 0x03, 0x00, 0x00, 0x00, 'a', 'b', 'c'}, uint16(2))
	f.Add([]byte{0x01, 0x00, 0x00, 0x00, 0x0c, 0x01, 0x00, 0x00, 0x00, 'a'}, uint16(1))
	f.Add([]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x00}, uint16(1))
	f.Fuzz(func(t *testing.T, out []byte, limit uint16) {
		const handle = 7
		var open, closed, reads int
		o := filetransfer.ObjectFunc(func(_ context.Context, m *uamethod.Method, _ []*ua.Variant) ([]*ua.Variant, error) {
			switch m {
			case uamethod.FileTypeOpen:
				open++
				return (&uamethod.FileTypeOpenOutput{FileHandle: handle}).Pack(), nil
			case uamethod.FileTypeClose:
				closed++
				return nil, nil
			}
			if reads++; reads > 3 {
				return (&uamethod.FileTypeReadOutput{}).Pack(), nil
			}
			var vs []*ua.Variant
			if _, err := ua.Decode(out, &vs); err != nil {
				return nil, errors.New("no arguments")
			}
			return vs, nil
		})
		b, err := o.ReadAll(context.Background(), int(limit))
		if err == nil && limit > 0 && len(b) > int(limit) {
			t.Fatalf("%d bytes, more than %d", len(b), limit)
		}
		if open != 1 || closed != 1 {
			t.Fatalf("opened %d times, closed %d times", open, closed)
		}
	})
}
