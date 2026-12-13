// SPDX-License-Identifier: MIT

package server

import (
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// The ConfigurationVersion Property of a NamespaceMetadata Object (Part 5
// §6.3.13). A Variable whose AccessLevelEx has the Constant bit "changes
// infrequently (e.g. by configuration change) and each change in Value shall
// trigger changes to the ConfigurationVersion Property (and the
// ConfigurationVersion Property shall be provided along with the parent
// NamespaceMetadata Object for the Namespace of the Variable)" (Part 3
// §8.58). The server provides it for a namespace with such a Variable: at
// Start, or when the first one is added later. It is the VersionTime of the
// last change, and greater than the one before. It starts with the time of
// the Start: "constant and volatile. The related ConfigurationVersion shall
// be changed with each Server restart" (Table 41), and the server does not
// know what a Value that is NonVolatile was before.
//
// A change is one made with SetAttribute, by the server or by a client's
// Write, to another value than the Variable had, and one of a data source (a
// ValueFunc) that ChangeNotification announces, as for the SemanticChange
// bit (model_change.go).

// constant reports whether n is a Variable with the Constant bit of its
// AccessLevelEx (Part 3 §8.58).
func (n *Node) constant() bool {
	return n.NodeClass() == ua.NodeClassVariable && n.accessLevelEx()&uint32(ua.AccessLevelExTypeConstant) != 0
}

// constantAdded provides the ConfigurationVersion of the namespace of n, a
// node that was added or whose AccessLevelEx was set, when n has the
// Constant bit. n may be in no namespace yet.
func (s *Server) constantAdded(n *Node) {
	if !n.constant() {
		return
	}
	if ns, ok := n.nodeNamespace(); ok && !ns.constant.Swap(true) {
		s.namespaceAdded(ns.ID())
	}
}

// startConfigurationVersion gives the NamespaceMetadata Object obj of the
// namespace idx its ConfigurationVersion. nsMeta.mu must be held.
func (s *Server) startConfigurationVersion(idx uint16, obj *Node) {
	if !s.nsMeta.started.Load() {
		return
	}
	prop := obj.property(propConfigurationVersion.name)
	if prop == nil {
		if prop = s.addMetadataProperty(obj, propConfigurationVersion); prop == nil {
			return
		}
	}
	if s.nsMeta.versioned == nil {
		s.nsMeta.versioned = map[uint16]bool{}
	}
	s.nsMeta.versioned[idx] = true
	s.advanceConfigurationVersion(prop)
}

// constantChanged changes the ConfigurationVersion of the namespace of n, a
// Variable with the Constant bit whose Value changed.
func (s *Server) constantChanged(n *Node) {
	if _, ok := n.nodeNamespace(); !ok {
		return
	}
	uri, ok := s.namespaceURI(int(n.ID().Namespace()))
	if !ok {
		return
	}
	obj := s.namespaceMetadataNode(uri)
	if obj == nil {
		return
	}
	if prop := obj.property(propConfigurationVersion.name); prop != nil {
		s.advanceConfigurationVersion(prop)
	}
}

// advanceConfigurationVersion sets prop to the VersionTime of now, or to the
// one after its value when that is not less.
func (s *Server) advanceConfigurationVersion(prop *Node) {
	if prop == nil || prop.appValue() {
		// A ConfigurationVersion whose value is the application's
		// (Node.SetValueFunc) is the application's: the server neither reads
		// nor replaces it.
		return
	}
	func() {
		s.nsMeta.versionMu.Lock()
		defer s.nsMeta.versionMu.Unlock()
		next := versionTime(time.Now())
		if dv := prop.Value(); dv != nil && dv.Value != nil {
			if cur, ok := dv.Value.Value().(uint32); ok && cur >= next {
				next = cur + 1
			}
		}
		setPropertyValue(prop, next)
	}()
	s.ChangeNotification(prop.ID())
}
