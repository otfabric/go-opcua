// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// Without a PubSubConfiguration object there are no reservations, and what is nil
// has no id.
func TestCheckReserved(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := &pubsubModel{}
	g := &ua.WriterGroupDataType{WriterGroupID: 0x8000}
	require.Equal(t, ua.StatusOK, m.checkReserved(ctx, "c", g))
	(&Server{}).releasePubSubIDs(nil)
	(&Server{ps: pubsubState{model: m}}).releasePubSubIDs(nil)

	s, err := New(EndPoint("localhost", 0), WithPubSub(pubsub.NewConfiguration(nil)))
	require.NoError(t, err)
	m.s, m.rt = s, s.PubSub()
	m.file = &configFile{m: m, reserved: map[string]*idReservation{}}
	require.Equal(t, ua.StatusOK, m.checkReserved(ctx, "c", g))
	sess := s.sb.NewSession()
	m.file.reserved[sess.ID.String()] = &idReservation{session: sess.ID, groups: map[uint16]bool{0x8000: true}, writers: map[uint16]bool{0x8001: true}}
	require.Equal(t, ua.StatusBadConfigurationError, m.checkReserved(ctx, "c", nil, g), "a caller without a Session")
	require.Equal(t, ua.StatusOK, m.checkReserved(ctx, "c", nil, &ua.WriterGroupDataType{DataSetWriters: []*ua.DataSetWriterDataType{nil, {DataSetWriterID: 0x8000}}}))
	require.Equal(t, ua.StatusBadConfigurationError, m.checkReserved(ctx, "c", &ua.WriterGroupDataType{DataSetWriters: []*ua.DataSetWriterDataType{{DataSetWriterID: 0x8001}}}))
}
