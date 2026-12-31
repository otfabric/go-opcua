// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/examplekit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// allowGuard is a decision point of the application that refuses nothing.
type allowGuard struct{}

func (allowGuard) CheckWrite(context.Context, *server.Session, *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}

func (allowGuard) CheckCall(context.Context, *server.Session, *ua.NodeID, *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}

// The observer is told what the client is: an operation that the address space
// refuses (AccessLevel, UserAccessLevel, WriteMask, UserWriteMask, no such
// node) is reported as refused, once, and not as allowed.
func TestSecurityObserver_RefusedByTheAddressSpace(t *testing.T) {
	const none, read, write = 0, byte(ua.AccessLevelTypeCurrentRead), byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite)
	for _, guarded := range []bool{false, true} {
		t.Run(fmt.Sprintf("guard=%v", guarded), func(t *testing.T) {
			events := make(chan server.SecurityEvent, 100)
			plant := examplekit.New(server.WithSecurityObserver(server.SecurityObserverFunc(func(e server.SecurityEvent) {
				if e.Kind == server.SecurityDecision || e.Kind == server.SecurityApplication {
					events <- e
				}
			}), server.SecurityObserverOptions{Decisions: true}))
			if guarded {
				plant.Server.AddGuard(allowGuard{})
			}
			plant.Server.SetHistorian(server.NewHistorian())
			node := func(name string, attrs map[ua.AttributeID]any) {
				n := plant.Variable(name, int32(1))
				for a, v := range attrs {
					require.NoError(t, n.SetAttribute(a, server.DataValueFromValue(v)))
				}
			}
			node("level", map[ua.AttributeID]any{ua.AttributeIDAccessLevel: read})
			node("hidden", map[ua.AttributeID]any{ua.AttributeIDAccessLevel: byte(none)})
			node("user", map[ua.AttributeID]any{ua.AttributeIDAccessLevel: write, ua.AttributeIDUserAccessLevel: byte(none)})
			node("mask", map[ua.AttributeID]any{ua.AttributeIDWriteMask: uint32(ua.AttributeWriteMaskDescription), ua.AttributeIDUserWriteMask: uint32(0)})
			plant.Start()
			defer plant.Close()
			c, ctx := plant.Connect(), context.Background()

			readAttr := func(name string, a ua.AttributeID) ua.StatusCode {
				res, err := c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: plant.ID(name), AttributeID: a}}})
				require.NoError(t, err)
				return res.Results[0].Status
			}
			writeAttr := func(name string, a ua.AttributeID, v any) ua.StatusCode {
				res, err := c.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: plant.ID(name), AttributeID: a, Value: server.DataValueFromValue(v)}}})
				require.NoError(t, err)
				return res.Results[0]
			}
			description := ua.NewLocalizedText("d")
			for _, tt := range []struct {
				name string
				do   func() ua.StatusCode
				node string
				want ua.StatusCode
			}{
				{"read", func() ua.StatusCode { return readAttr("level", ua.AttributeIDValue) }, "level", ua.StatusOK},
				{"read/AccessLevel", func() ua.StatusCode { return readAttr("hidden", ua.AttributeIDValue) }, "hidden", ua.StatusBadNotReadable},
				{"read/UserAccessLevel", func() ua.StatusCode { return readAttr("user", ua.AttributeIDValue) }, "user", ua.StatusBadUserAccessDenied},
				{"read/another Attribute", func() ua.StatusCode { return readAttr("user", ua.AttributeIDBrowseName) }, "user", ua.StatusOK},
				{"read/no node", func() ua.StatusCode { return readAttr("none", ua.AttributeIDValue) }, "none", ua.StatusBadNodeIDUnknown},
				{"write/AccessLevel", func() ua.StatusCode { return writeAttr("level", ua.AttributeIDValue, int32(2)) }, "level", ua.StatusBadNotWritable},
				{"write/UserAccessLevel", func() ua.StatusCode { return writeAttr("user", ua.AttributeIDValue, int32(2)) }, "user", ua.StatusBadUserAccessDenied},
				{"write/WriteMask", func() ua.StatusCode { return writeAttr("level", ua.AttributeIDDescription, description) }, "level", ua.StatusBadNotWritable},
				{"write/UserWriteMask", func() ua.StatusCode { return writeAttr("mask", ua.AttributeIDDescription, description) }, "mask", ua.StatusBadUserAccessDenied},
				{"write/no node", func() ua.StatusCode { return writeAttr("none", ua.AttributeIDValue, int32(2)) }, "none", ua.StatusBadNodeIDUnknown},
				{"history/AccessLevel", func() ua.StatusCode {
					res, err := c.HistoryReadRawModified(ctx, []*ua.HistoryReadValueID{{NodeID: plant.ID("level"), DataEncoding: &ua.QualifiedName{}}},
						&ua.ReadRawModifiedDetails{StartTime: time.Now().Add(-time.Hour), EndTime: time.Now()})
					require.NoError(t, err)
					return res.Results[0].StatusCode
				}, "level", ua.StatusBadNotReadable},
				{"browse/no node", func() ua.StatusCode {
					res, err := c.Browse(ctx, &ua.BrowseRequest{NodesToBrowse: []*ua.BrowseDescription{{NodeID: plant.ID("none"), ReferenceTypeID: &ua.NodeID{}}}})
					require.NoError(t, err)
					return res.Results[0].StatusCode
				}, "none", ua.StatusBadNodeIDUnknown},
			} {
				t.Run(tt.name, func(t *testing.T) {
					require.Equal(t, tt.want, tt.do())
					plant.Server.ReportSecurityEvent(server.SecurityEvent{Reason: "mark"})
					var got []server.SecurityEvent
					for {
						e := <-events
						if e.Kind == server.SecurityApplication {
							break
						}
						if e.NodeID.Equal(plant.ID(tt.node)) {
							got = append(got, e)
						}
					}
					require.Len(t, got, 1)
					require.Equal(t, tt.want, got[0].Status)
					want := server.DecisionMandated
					if tt.want == ua.StatusOK {
						want = server.DecisionAllowed
					}
					require.Equal(t, want, got[0].Check)
				})
			}
		})
	}
}
