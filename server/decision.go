// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"

	"github.com/otfabric/go-opcua/internal/credentials"
	"github.com/otfabric/go-opcua/ua"
)

// What the server does with the answers of the decision points of the
// application: the [AccessController] and its optional interfaces, the
// [Guard]s, the [PubSubAuthorizer], the [PushAuthorizer], the Authorizers of
// [RoleManagement], [FileConfig], [FileDirectoryConfig] and
// [TrustListConfig].

// decided is the result of a decision point of the application: StatusOK
// allows the operation, a Bad code refuses it with that code, and any other
// code, a Good or Uncertain one that is not StatusOK, refuses it with
// Bad_UserAccessDenied. An operation that is not carried out is not reported
// with a code that says it succeeded.
func decided(st ua.StatusCode) ua.StatusCode {
	if st == ua.StatusOK || isBad(st) {
		return st
	}
	return ua.StatusBadUserAccessDenied
}

// stillAsked returns why an operation that a decision point of the application
// allowed is not carried out: the request ended because the server is closing
// (Bad_Shutdown), or the session of the request was closed while it was asked
// (Bad_SessionClosed). StatusOK when it may go on. What an operation of the
// same request did before is not undone. Without a decision point of the
// application nothing was asked.
func (s *Server) stillAsked(ctx context.Context, sess *session) ua.StatusCode {
	if !s.asksApplication() {
		return ua.StatusOK
	}
	if ctx.Err() != nil {
		return ua.StatusBadShutdown
	}
	if sess != nil && !s.sb.has(sess) {
		return ua.StatusBadSessionClosed
	}
	return ua.StatusOK
}

// mandated is what the specification makes the result of an operation whatever
// the user, checked between the permissions of the server and the decision
// points of the application: a node that does not exist (Bad_NodeIdUnknown),
// AccessRestrictions the channel does not meet (Bad_SecurityModeInsufficient),
// AccessLevel or Executable that rule the operation out for everyone
// (Bad_NotReadable, Bad_NotWritable, Bad_NotExecutable). A refusal of the
// application then does not replace it. nil checks nothing.
type mandated func() ua.StatusCode

// beforeApplication runs pre, if any, when there is a decision point of the
// application to be asked after it. Without one the service checks the same
// itself where it carries the operation out.
func (s *Server) beforeApplication(pre mandated) ua.StatusCode {
	if pre == nil || !s.asksApplication() {
		return ua.StatusOK
	}
	return pre()
}

// asksApplication reports whether an operation may be refused by a decision
// point of the application: an AccessController other than the
// DefaultAccessController, or a Guard.
func (s *Server) asksApplication() bool {
	if _, ok := s.cfg.accessController.(DefaultAccessController); !ok {
		return true
	}
	return len(s.guardList()) > 0
}

// mandatedNode returns the node nid of an operation for mandated, or why there
// is none: Bad_NodeIdUnknown for a node of a namespace of the server that does
// not exist, or of a namespace that does not exist. A nil node with StatusOK
// is one the mandated checks leave to the operation: nid is nil, or of a
// namespace of the application whose type the server does not know and that
// only tells a node is missing when the operation is carried out.
func (s *Server) mandatedNode(nid *ua.NodeID) (*Node, ua.StatusCode) {
	if nid == nil {
		return nil, ua.StatusOK
	}
	ns, err := s.Namespace(int(nid.Namespace()))
	if err != nil {
		return nil, ua.StatusBadNodeIDUnknown
	}
	n := ns.Node(nid)
	if n == nil {
		if _, ok := ns.(*NodeNameSpace); ok {
			return nil, ua.StatusBadNodeIDUnknown
		}
	}
	return n, ua.StatusOK
}

// accessLevelMandated is the part of the AccessLevel of n for everyone:
// Bad_NotReadable or Bad_NotWritable when it lacks flag.
func accessLevelMandated(n *Node, flag ua.AccessLevelType) ua.StatusCode {
	if st := n.AccessStatus(flag); st != ua.StatusBadUserAccessDenied {
		return st
	}
	return ua.StatusOK
}

// clone returns a copy of c that shares nothing with it: what a decision point
// of the application gets, so that what it changes is not what the server
// checks and records afterwards.
func (c *MethodCaller) clone() *MethodCaller {
	if c == nil {
		return nil
	}
	cp := *c
	cp.SessionID = cloneNodeID(c.SessionID)
	cp.Identity = credentials.CloneIdentity(c.Identity)
	cp.Roles = cloneNodeIDs(c.Roles)
	cp.ClientCertificate = slices.Clone(c.ClientCertificate)
	if c.SpanContext != nil {
		sc := *c.SpanContext
		cp.SpanContext = &sc
	}
	return &cp
}

// cloneNodeID returns a copy of n, nil for nil.
func cloneNodeID(n *ua.NodeID) *ua.NodeID {
	if n == nil {
		return nil
	}
	cp := *n
	return &cp
}

// cloneNodeIDs returns a copy of ids and of the NodeIds in it, nil for nil.
func cloneNodeIDs(ids []*ua.NodeID) []*ua.NodeID {
	if ids == nil {
		return nil
	}
	out := make([]*ua.NodeID, len(ids))
	for i, n := range ids {
		out[i] = cloneNodeID(n)
	}
	return out
}
