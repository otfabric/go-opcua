// SPDX-License-Identifier: MIT

package server

import (
	"github.com/otfabric/go-opcua/ua"
)

// EventEmitter provides the ability to emit events on server nodes.
// Subscriptions monitoring those nodes for events will receive the notifications.
type EventEmitter interface {
	EmitEvent(nodeID *ua.NodeID, fields *ua.EventFieldList) error
}

// EmitEvent sends an event notification to all event items watching the given
// node; the items of its other Attributes get data changes only (Part 4 §7.25).
// The fields should contain the event fields matching the select clauses requested by clients.
func (s *Server) EmitEvent(nodeID *ua.NodeID, fields *ua.EventFieldList) error {
	if s.monitoredItems() == nil {
		return nil
	}

	s.MonitoredItemService.Mu.Lock()
	items, ok := s.MonitoredItemService.Nodes[nodeID.String()]
	if !ok {
		s.MonitoredItemService.Mu.Unlock()
		return nil
	}

	// Copy the list under the lock to avoid holding it while sending.
	targets := make([]*MonitoredItem, len(items))
	copy(targets, items)
	s.MonitoredItemService.Mu.Unlock()

	for _, item := range targets {
		if item == nil || item.Sub == nil || !item.isEvent {
			continue
		}
		ef := &ua.EventFieldList{
			ClientHandle: item.Req.RequestedParameters.ClientHandle,
			EventFields:  fields.EventFields,
		}
		item.Sub.queueEvent(item, ef, false, nil)
		s.MonitoredItemService.trigger(item)
	}

	return nil
}
