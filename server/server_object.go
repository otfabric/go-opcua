// SPDX-License-Identifier: MIT

package server

import (
	"math"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// The Mandatory Properties of the Server Object the ConformanceUnit Base
// Info Core Structure 2 of OPC 10000-7 exposes and the built-in node set
// declares without a value: ServerArray and ServiceLevel of ServerType
// (OPC 10000-5 §6.3.1) and RedundancySupport of its ServerRedundancy
// Object (OPC 10000-5 §6.3.7); and the Optional UrisVersion of ServerType
// (§6.3.1).

// The ServiceLevel sub-ranges of OPC 10000-4 §6.6.2.4.2, Table 105.
const (
	// serviceLevelMaintenance: "new Clients shall not connect and
	// currently connected Clients shall disconnect".
	serviceLevelMaintenance byte = 0
	// serviceLevelNoData: "The Failed Server is not operational ... The
	// Server most likely has no data other than ServiceLevel, ServerStatus
	// and diagnostic information available".
	serviceLevelNoData byte = 1
	// serviceLevelDegraded is the top of the Degraded sub-range 2-199:
	// "The Server is partially operational".
	serviceLevelDegraded byte = 199
	// serviceLevelHealthy is the top of the Healthy sub-range 200-255:
	// "The Server is fully operational".
	serviceLevelHealthy byte = 255
)

// serviceLevel returns the ServiceLevel for a ServerState. The algorithm
// within each sub-range is server specific, but every server "shall adhere
// to the sub-ranges" (OPC 10000-4 §6.6.2.4.2). The server knows nothing of
// the data sources of the application, so it derives the level from the
// State of its ServerStatus (OPC 10000-5 §12.6, Table 234):
//
//   - RUNNING_0, "The Server is running normally", is Healthy (255);
//   - TEST_5, where "The outputs are disconnected from the real hardware,
//     but the Server will otherwise behave normally", is Degraded (199);
//   - SHUTDOWN_4, "an indication to Clients connected to the Server to
//     orderly disconnect", is Maintenance (0), with EstimatedReturnTime
//     telling when to come back;
//   - FAILED_1, NO_CONFIGURATION_2 ("does not transfer data"),
//     SUSPENDED_3 ("not receiving or sending data"), COMMUNICATION_FAULT_6
//     (Part 4: "If the underlying system has failed, typically the
//     ServerStatus would indicate COMMUNICATION_FAULT") and UNKNOWN_7 are
//     NoData (1).
func serviceLevel(state ua.ServerState) byte {
	switch state {
	case ua.ServerStateRunning:
		return serviceLevelHealthy
	case ua.ServerStateTest:
		return serviceLevelDegraded
	case ua.ServerStateShutdown:
		return serviceLevelMaintenance
	default:
		return serviceLevelNoData
	}
}

// bindServerObject serves the Properties of the Server Object without a
// value in the node set:
//
//   - ServerArray, the server table: "Index 0 is reserved for the URI of
//     the local Server", and "The ApplicationUri of an OPC UA Server shall
//     be identical to the URI set in index 0 of the ServerArray" (OPC
//     10000-5 §6.3.1), followed by the remote servers of the References
//     that AddReferences added (serverIndex);
//   - ServiceLevel, from the ServerState (serviceLevel);
//   - ServerRedundancy.RedundancySupport: a server that does not support
//     redundancy "provides an Object of type ServerRedundancyType with the
//     Property RedundancySupport set to none" (OPC 10000-5 §6.3.1, §6.3.7);
//   - UrisVersion, the version of the ServerArray and the NamespaceArray
//     (urisVersion).
func (s *Server) bindServerObject() {
	for _, c := range []struct {
		nodeID uint32
		value  func() any
	}{
		{id.ServerServerArray, func() any { return s.serverArray() }},
		{id.ServerServiceLevel, func() any { return serviceLevel(s.Status().State) }},
		{id.ServerServerRedundancyRedundancySupport, func() any { return int32(ua.RedundancySupportNone) }},
		{id.ServerURIsVersion, func() any { return s.urisVersion.Load() }},
	} {
		n := s.ownNode(c.nodeID)
		if n == nil {
			continue
		}
		value := c.value
		n.mu.Lock()
		n.setValueFuncLocked(func() *ua.DataValue { return DataValueFromValue(value()) }, n.appVal)
		n.mu.Unlock()
	}
}

// maxRemoteServers limits the remote servers of the server table, which keeps
// them: "The Server shall not modify or delete entries of this table while any
// client has an open session" (OPC 10000-5 §6.3.1).
const maxRemoteServers = 1000

// maxServerURILength limits a URI of the server table.
const maxServerURILength = 4096

// serverArray returns the server table.
func (s *Server) serverArray() []string {
	s.remoteServersMu.Lock()
	defer s.remoteServersMu.Unlock()
	return append([]string{s.cfg.applicationURI}, s.remoteServers...)
}

// knowsServer reports whether index is one of the server table.
func (s *Server) knowsServer(index uint32) bool {
	s.remoteServersMu.Lock()
	defer s.remoteServersMu.Unlock()
	return uint64(index) <= uint64(len(s.remoteServers))
}

// serverIndex returns the index of the server uri in the server table and adds
// it to the table: "adding new References to the AddressSpace shall require
// that the Server add new Server ids to the Server's ServerArray Variable" (OPC
// 10000-4 §5.8.3.1). It returns false for the server that does not fit the
// table.
func (s *Server) serverIndex(uri string) (uint32, bool) {
	s.remoteServersMu.Lock()
	i := slices.Index(s.remoteServers, uri)
	added := i < 0 && len(s.remoteServers) < maxRemoteServers
	if added {
		i = len(s.remoteServers)
		s.remoteServers = append(s.remoteServers, uri)
		s.raiseUrisVersion()
	}
	s.remoteServersMu.Unlock()
	if added {
		s.urisChanged(id.ServerServerArray)
	}
	return uint32(i + 1), i >= 0
}

// UrisVersion "defines the version of the ServerArray and the NamespaceArray.
// Everytime the ServerArray or the NamespaceArray is changed, the value of the
// UrisVersion shall be updated to a value greater than the previous value"
// (OPC 10000-5 §6.3.1). It is a VersionTime, "the time in seconds since the
// year 2000", and "If a Variable is initialized with a VersionTime value, the
// value shall be either loaded from persisted configuration or time
// synchronization shall be available to ensure a unique version is applied"
// (OPC 10000-4 §7.43). The server does not persist it, so it takes the clock:
//
//   - Before the first Start it is 0, which "is used to indicate that no
//     version information is available" (§7.43): the application is still
//     adding its namespaces, and no client can read them yet.
//   - Start sets it to the VersionTime of that moment.
//   - Each change after that, of a namespace added (AddNamespace) or a server
//     added to the server table (serverIndex), sets it to the VersionTime of
//     the change, or to one more than it was when that is not greater (two
//     changes in one second, a clock set back), under the lock of the array,
//     so that a reader sees no array newer than its version. It stays at the
//     largest VersionTime once it has reached it.
//
// The spec says nothing of a restart. A program that starts the server again
// starts the version from the clock again: its first value is greater than
// every value of the run before when the clock of the host is synchronized
// and the run before did not change the arrays more often than once a second
// until it ended. That is the reading of this library.

// startUrisVersion gives the UrisVersion its first value, at the first Start.
func (s *Server) startUrisVersion() {
	s.urisVersion.CompareAndSwap(0, versionTime(time.Now()))
}

// raiseUrisVersion raises the UrisVersion for a change of the NamespaceArray
// or the ServerArray at the time now. Before the first Start it does nothing.
func (s *Server) raiseUrisVersion() {
	if s.unstarted.Load() {
		return
	}
	s.raiseUrisVersionAt(time.Now())
}

// raiseUrisVersionAt raises the UrisVersion to the VersionTime of now, or to
// one more than it is when that is not greater.
func (s *Server) raiseUrisVersionAt(now time.Time) {
	for {
		v := s.urisVersion.Load()
		if v == math.MaxUint32 {
			return
		}
		if s.urisVersion.CompareAndSwap(v, max(versionTime(now), v+1)) {
			return
		}
	}
}

// urisChanged notifies the MonitoredItems of the array that changed, the
// NamespaceArray or the ServerArray, and of the UrisVersion. It is called
// without a lock of the arrays held.
func (s *Server) urisChanged(array uint32) {
	s.notifyLater(ua.NewNumericNodeID(0, array))
	s.notifyLater(ua.NewNumericNodeID(0, id.ServerURIsVersion))
}
