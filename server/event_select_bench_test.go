// SPDX-License-Identifier: MIT

package server

import (
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// BenchmarkEventTypeMatches walks from the type of an alarm to the type of a
// SelectClause, which the server does for each field, item and event.
func BenchmarkEventTypeMatches(b *testing.B) {
	s, err := New(EndPoint("localhost", 0))
	if err != nil {
		b.Fatal(err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			b.Error(err)
		}
	}()
	for _, bb := range []struct {
		name     string
		expected uint32
	}{{"same", id.ExclusiveLimitAlarmType}, {"ConditionType", id.ConditionType}, {"none", id.AuditEventType}} {
		b.Run(bb.name, func(b *testing.B) {
			actual, expected := ua.NewNumericNodeID(0, id.ExclusiveLimitAlarmType), ua.NewNumericNodeID(0, bb.expected)
			b.ReportAllocs()
			for b.Loop() {
				if s.eventTypeMatches(actual, expected) != (bb.name != "none") {
					b.Fatal("wrong result")
				}
			}
		})
	}
}
