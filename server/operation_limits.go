// SPDX-License-Identifier: MIT

package server

import (
	"github.com/otfabric/go-opcua/ua"
)

// WithOperationLimits sets the OperationLimits of the server: how many
// operations one call of a service may carry (Part 5 §6.3.11
// OperationLimitsType). A request with more operations than its limit fails
// as a whole with Bad_TooManyOperations (Part 4 §7.38). The limits are
// published in Server.ServerCapabilities.OperationLimits, so the advertised
// values are always the enforced ones.
//
// A field of zero means no limit, which is also how the spec reads a zero in
// OperationLimits. Without this option every limit is 32.
//
// The limits apply as follows:
//
//   - MaxNodesPerRead: Read
//   - MaxNodesPerWrite: Write
//   - MaxNodesPerMethodCall: Call
//   - MaxNodesPerBrowse: Browse, BrowseNext
//   - MaxNodesPerRegisterNodes: RegisterNodes, UnregisterNodes
//   - MaxNodesPerTranslateBrowsePathsToNodeIDs: TranslateBrowsePathsToNodeIds
//   - MaxNodesPerNodeManagement: AddNodes, AddReferences, DeleteNodes,
//     DeleteReferences
//   - MaxMonitoredItemsPerCall: CreateMonitoredItems, ModifyMonitoredItems,
//     SetMonitoringMode, DeleteMonitoredItems, SetTriggering (the sum
//     of its link lists)
//   - MaxNodesPerHistoryReadData / MaxNodesPerHistoryReadEvents: HistoryRead
//     of data / of events
//   - MaxNodesPerHistoryUpdateData / MaxNodesPerHistoryUpdateEvents: the data
//     / event details of HistoryUpdate
//
// SetPublishingMode, TransferSubscriptions and DeleteSubscriptions, which have
// no limit among them, take as many SubscriptionIds as the server keeps
// subscriptions ([WithMaxSubscriptions]), and 1024 if it keeps fewer.
func WithOperationLimits(l OperationalLimits) Option {
	return func(s *serverConfig) error {
		s.cap.OperationalLimits = l
		return nil
	}
}

// exceeds reports whether n operations exceed limit; zero is no limit.
func exceeds(n int, limit uint32) bool {
	return limit > 0 && uint64(n) > uint64(limit)
}

// checkOperationLimits checks the number of operations of a request against
// the OperationLimits of the server (Part 5 §6.3.11). It returns
// Bad_TooManyOperations when a limit is exceeded (Part 4 §7.38: the service
// fails as a whole), StatusOK otherwise.
func (s *Server) checkOperationLimits(req ua.Request) ua.StatusCode {
	l := &s.cfg.cap.OperationalLimits
	over := false
	switch r := req.(type) {
	case *ua.ReadRequest:
		over = exceeds(len(r.NodesToRead), l.MaxNodesPerRead)
	case *ua.WriteRequest:
		over = exceeds(len(r.NodesToWrite), l.MaxNodesPerWrite)
	case *ua.CallRequest:
		over = exceeds(len(r.MethodsToCall), l.MaxNodesPerMethodCall)
	case *ua.BrowseRequest:
		over = exceeds(len(r.NodesToBrowse), l.MaxNodesPerBrowse)
	case *ua.BrowseNextRequest:
		over = exceeds(len(r.ContinuationPoints), l.MaxNodesPerBrowse)
	case *ua.RegisterNodesRequest:
		over = exceeds(len(r.NodesToRegister), l.MaxNodesPerRegisterNodes)
	case *ua.UnregisterNodesRequest:
		over = exceeds(len(r.NodesToUnregister), l.MaxNodesPerRegisterNodes)
	case *ua.TranslateBrowsePathsToNodeIDsRequest:
		over = exceeds(len(r.BrowsePaths), l.MaxNodesPerTranslateBrowsePathsToNodeIDs)
	case *ua.AddNodesRequest:
		over = exceeds(len(r.NodesToAdd), l.MaxNodesPerNodeManagement)
	case *ua.AddReferencesRequest:
		over = exceeds(len(r.ReferencesToAdd), l.MaxNodesPerNodeManagement)
	case *ua.DeleteNodesRequest:
		over = exceeds(len(r.NodesToDelete), l.MaxNodesPerNodeManagement)
	case *ua.DeleteReferencesRequest:
		over = exceeds(len(r.ReferencesToDelete), l.MaxNodesPerNodeManagement)
	case *ua.CreateMonitoredItemsRequest:
		over = exceeds(len(r.ItemsToCreate), l.MaxMonitoredItemsPerCall)
	case *ua.ModifyMonitoredItemsRequest:
		over = exceeds(len(r.ItemsToModify), l.MaxMonitoredItemsPerCall)
	case *ua.SetMonitoringModeRequest:
		over = exceeds(len(r.MonitoredItemIDs), l.MaxMonitoredItemsPerCall)
	case *ua.DeleteMonitoredItemsRequest:
		over = exceeds(len(r.MonitoredItemIDs), l.MaxMonitoredItemsPerCall)
	case *ua.SetTriggeringRequest:
		// "the maximum size of the sum of the linksToAdd and linksToRemove
		// arrays" (Part 5 §6.3.11).
		over = exceeds(len(r.LinksToAdd)+len(r.LinksToRemove), l.MaxMonitoredItemsPerCall)
	case *ua.HistoryReadRequest:
		// The event limit is checked by the HistoryRead handler together
		// with the ReadEventDetails.
		if !isEventReadDetails(r.HistoryReadDetails) {
			over = exceeds(len(r.NodesToRead), l.MaxNodesPerHistoryReadData)
		}
	case *ua.HistoryUpdateRequest:
		// The event details are counted by the HistoryUpdate handler.
		data := 0
		for _, d := range r.HistoryUpdateDetails {
			if d == nil || !isEventUpdateDetails(d.Value) {
				data++
			}
		}
		over = exceeds(data, l.MaxNodesPerHistoryUpdateData)
	// Part 4 Tables 87, 95 and 98.
	case *ua.SetPublishingModeRequest:
		over = len(r.SubscriptionIDs) > s.cfg.subscriptionIDLimit()
	case *ua.TransferSubscriptionsRequest:
		over = len(r.SubscriptionIDs) > s.cfg.subscriptionIDLimit()
	case *ua.DeleteSubscriptionsRequest:
		over = len(r.SubscriptionIDs) > s.cfg.subscriptionIDLimit()
	}
	if over {
		return ua.StatusBadTooManyOperations
	}
	return ua.StatusOK
}

// hasNothingToDo reports whether the request has an empty list of
// operations, of a service whose result codes have Bad_NothingToDo (Part 4
// §5.8 to §5.14); "No processing could be done because there was nothing to
// do" (Table 178). SetTriggering, which has two lists, and QueryFirst check
// it themselves.
func hasNothingToDo(req ua.Request) bool {
	switch r := req.(type) {
	case *ua.AddNodesRequest: // Table 23
		return len(r.NodesToAdd) == 0
	case *ua.AddReferencesRequest: // Table 26
		return len(r.ReferencesToAdd) == 0
	case *ua.DeleteNodesRequest: // Table 29
		return len(r.NodesToDelete) == 0
	case *ua.DeleteReferencesRequest: // Table 32
		return len(r.ReferencesToDelete) == 0
	case *ua.BrowseRequest: // Table 35
		return len(r.NodesToBrowse) == 0
	case *ua.BrowseNextRequest: // Table 38
		return len(r.ContinuationPoints) == 0
	case *ua.TranslateBrowsePathsToNodeIDsRequest: // Table 41
		return len(r.BrowsePaths) == 0
	case *ua.RegisterNodesRequest: // Table 44
		return len(r.NodesToRegister) == 0
	case *ua.UnregisterNodesRequest: // Table 46
		return len(r.NodesToUnregister) == 0
	case *ua.ReadRequest: // Table 48
		return len(r.NodesToRead) == 0
	case *ua.HistoryReadRequest: // Table 51
		return len(r.NodesToRead) == 0
	case *ua.WriteRequest: // Table 54
		return len(r.NodesToWrite) == 0
	case *ua.HistoryUpdateRequest: // Table 57
		return len(r.HistoryUpdateDetails) == 0
	case *ua.CallRequest: // Table 60
		return len(r.MethodsToCall) == 0
	case *ua.CreateMonitoredItemsRequest: // Table 64
		return len(r.ItemsToCreate) == 0
	case *ua.ModifyMonitoredItemsRequest: // Table 67
		return len(r.ItemsToModify) == 0
	case *ua.SetMonitoringModeRequest: // Table 70
		return len(r.MonitoredItemIDs) == 0
	case *ua.DeleteMonitoredItemsRequest: // Table 76
		return len(r.MonitoredItemIDs) == 0
	case *ua.SetPublishingModeRequest: // Table 87
		return len(r.SubscriptionIDs) == 0
	case *ua.TransferSubscriptionsRequest: // Table 95
		return len(r.SubscriptionIDs) == 0
	case *ua.DeleteSubscriptionsRequest: // Table 98
		return len(r.SubscriptionIDs) == 0
	}
	return false
}

// isEventReadDetails reports whether the HistoryReadDetails of a HistoryRead
// read events.
func isEventReadDetails(eo *ua.ExtensionObject) bool {
	if eo == nil {
		return false
	}
	switch eo.Value.(type) {
	case *ua.ReadEventDetails, ua.ReadEventDetails,
		*ua.ReadEventDetails2, ua.ReadEventDetails2,
		*ua.ReadEventDetailsSorted, ua.ReadEventDetailsSorted:
		return true
	}
	return false
}
