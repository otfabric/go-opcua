// SPDX-License-Identifier: MIT

package server

import (
	"slices"

	"github.com/otfabric/go-opcua/ua"
)

// EventEmitter provides the ability to emit events on server nodes.
// Subscriptions monitoring those nodes for events will receive the notifications.
type EventEmitter interface {
	EmitEvent(nodeID *ua.NodeID, fields *ua.EventFieldList) error
}

// EmitEvent sends an event notification to all event items watching the given
// node or, if it is an Object used as EventNotifier, a View that has it and
// supports Events (Part 3 §5.4); the items of its other Attributes get data changes only (Part 4 §7.25).
// The fields should contain the event fields matching the select clauses requested by clients.
//
// The fields are sent as they are, with no event the server knows: no filter is applied,
// and neither the ReceiveEvents permission nor the AccessRestrictions of the notifier and
// of an event are checked again when they are sent. An event whose receivers may lose
// their rights belongs in EmitBaseEvent.
func (s *Server) EmitEvent(nodeID *ua.NodeID, fields *ua.EventFieldList) error {
	if s.monitoredItems() == nil {
		return nil
	}

	views := s.viewsOfNotifiers([]*ua.NodeID{nodeID})

	// Copy the lists under the lock to avoid holding it while sending.
	s.MonitoredItemService.Mu.Lock()
	targets := slices.Clone(s.MonitoredItemService.Nodes[nodeID.String()])
	for _, view := range views {
		targets = append(targets, s.MonitoredItemService.Nodes[view.String()]...)
	}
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
