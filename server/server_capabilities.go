// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"slices"
	"strings"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// The Mandatory Properties of ServerCapabilitiesType (OPC 10000-5 §6.3.2)
// that the built-in node set declares without a value, besides the
// continuation point limits (continuation_points.go): ServerProfileArray,
// LocaleIdArray, MinSupportedSampleRate, MaxHistoryContinuationPoints and
// SoftwareCertificates.

// defaultLocaleIDs are the LocaleIds of the texts the server writes itself
// (event Messages, state names): "en".
var defaultLocaleIDs = []string{"en"}

// WithServerProfiles sets the ServerProfileArray of the ServerCapabilities
// (OPC 10000-5 §6.3.2): the URIs of the Profiles of OPC 10000-7 the server
// supports, "limited to the Profiles the Server supports in its current
// configuration". Without the option the array holds the Profiles the
// library evidences, those whose mandatory ConformanceUnits all have tests in
// the inventory of docs/profiles.md, when the configuration provides these
// units: an opc.tcp endpoint, a SecurityPolicy other than None with an
// ApplicationInstanceCertificate, [WithParallelSessions],
// [WithModelChangeEvents] and limits not below the minimums of the units (two
// Sessions, two MonitoredItems per Subscription, Reads of two Nodes); else it
// is empty. A server that turns off something else a Profile needs (see
// docs/profiles.md) uses the option, which replaces that list; with no URIs
// the array is empty.
func WithServerProfiles(uris ...string) Option {
	return func(s *serverConfig) error {
		s.serverProfiles = append([]string{}, uris...)
		return nil
	}
}

// WithConformanceUnits sets the ConformanceUnits Property of the
// ServerCapabilities (OPC 10000-5 §6.3.2): the conformance units the server
// supports, "limited to the ConformanceUnits the Server supports in its
// current configuration". Without the option the Property holds the units of
// OPC 10000-7 the library evidences for a server (docs/profiles.md) and the
// configuration provides. The option replaces that list, for a server that
// supports more units, such as those of a companion specification, or turns
// off something a unit needs; with no units the array is empty.
func WithConformanceUnits(units ...*ua.QualifiedName) Option {
	return func(s *serverConfig) error {
		list := make([]*ua.QualifiedName, len(units))
		for i, u := range units {
			if u == nil {
				return errors.New("server: nil conformance unit")
			}
			list[i] = &ua.QualifiedName{NamespaceIndex: u.NamespaceIndex, Name: u.Name}
		}
		s.conformanceUnits = list
		return nil
	}
}

// WithLocaleIDs sets the LocaleIdArray of the ServerCapabilities (OPC
// 10000-5 §6.3.2), the LocaleIds "that are known to be supported by the
// Server", for an application that serves texts in more locales. Without
// the option, or with no LocaleIds, the array is ["en"], the locale of the
// texts the server writes.
func WithLocaleIDs(locales ...string) Option {
	return func(s *serverConfig) error {
		s.localeIDs = slices.Clone(locales)
		return nil
	}
}

// serverProfile is a Profile of OPC 10000-7 with its mandatory
// ConformanceUnits (server_profiles_gen.go).
type serverProfile struct {
	uri   string
	units []string
}

// serverProfileArray returns the ServerProfileArray: that of
// WithServerProfiles, or the evidenced Profiles whose mandatory units the
// configuration provides.
func (s *serverConfig) serverProfileArray() []string {
	if s.serverProfiles != nil {
		return slices.Clone(s.serverProfiles)
	}
	uris := []string{}
	for _, p := range evidencedServerProfiles {
		if !slices.ContainsFunc(p.units, func(u string) bool { return !s.providesUnit(u) }) {
			uris = append(uris, p.uri)
		}
	}
	return uris
}

// conformanceUnitArray returns the value of the ConformanceUnits Property:
// that of WithConformanceUnits, or the evidenced units the configuration
// provides, in namespace 0, that of OPC 10000-7.
func (s *serverConfig) conformanceUnitArray() []*ua.QualifiedName {
	units := []*ua.QualifiedName{}
	if s.conformanceUnits != nil {
		for _, u := range s.conformanceUnits {
			units = append(units, &ua.QualifiedName{NamespaceIndex: u.NamespaceIndex, Name: u.Name})
		}
		return units
	}
	for _, u := range evidencedServerUnits {
		if s.providesUnit(u) {
			units = append(units, &ua.QualifiedName{Name: u})
		}
	}
	return units
}

// providesUnit reports whether the configuration provides an evidenced
// ConformanceUnit.
func (s *serverConfig) providesUnit(unit string) bool {
	provided, conditional := unitConditions[unit]
	return !conditional || provided(s)
}

// unitConditions are the evidenced ConformanceUnits the configuration may
// take from the server, with their condition. Every other unit is what each
// server does. The numbers are those of the texts of the units; each is
// compared with the limits that apply to it alone, because the limits are
// what a client may reach, not what is reserved for it.
var unitConditions = map[string]func(*serverConfig) bool{
	// The transports.
	"Protocol UA TCP": func(s *serverConfig) bool { return len(s.endpoints) > 0 },
	"UA Secure Conversation": func(s *serverConfig) bool {
		return len(s.endpoints)+len(s.wss.endpoints) > 0
	},

	// Security.
	"Security Default ApplicationInstance Certificate": (*serverConfig).hasSecurity,
	// "Support one of SecurityPolicy [ECC-A] or SecurityPolicy [ECC-B]":
	// the policies of the curves 25519 and P-256.
	"Security ECC Policy": func(s *serverConfig) bool {
		return slices.ContainsFunc(s.enabledSec, func(sec security) bool {
			name := strings.TrimPrefix(sec.secPolicy, ua.SecurityPolicyURIPrefix)
			_, _, ok := s.identityFor(sec.secPolicy)
			return ok && (strings.HasPrefix(name, "ECC_curve25519") || strings.HasPrefix(name, "ECC_nistP256"))
		})
	},
	// "skip the trust check when validating certificates", "Certificates
	// are just used for message security", "Users level is used for
	// authentication".
	"Security – No Application Authentication": func(s *serverConfig) bool {
		return s.hasSecurity() && s.clientCertificateValidator == nil && s.offersUsers() && !s.offersAnonymous()
	},
	// A Session has another user to change to.
	"Session Change User": (*serverConfig).offersUsers,

	// Sessions: "multiple Sessions from same or different Clients", "the
	// Sessions operate in parallel".
	"Session Multiple": func(s *serverConfig) bool { return !s.serialRequests && s.sessionLimit() >= 2 },

	// Views: "minimum 1 continuation point per Session".
	"View Basic 2": func(s *serverConfig) bool { return s.browseContinuationPointLimit() >= 1 },

	// Attributes: "one or more Attributes of one or more Nodes"; an
	// OperationLimit of 0 is no limit.
	"Attribute Read": func(s *serverConfig) bool { return !exceeds(2, s.cap.OperationalLimits.MaxNodesPerRead) },
	"Attribute Write Values": func(s *serverConfig) bool {
		return !exceeds(2, s.cap.OperationalLimits.MaxNodesPerWrite)
	},

	// Subscriptions: "at least 2 Publish Service requests per Session",
	// "at least 2 MonitoredItems per Subscription".
	"Subscription Publish Basic": func(s *serverConfig) bool {
		return publishQueueSize(s.subscriptionsPerSessionLimit()) >= 2
	},
	"Monitor Items 2": func(s *serverConfig) bool {
		return min(s.monitoredItemsPerSubscriptionLimit(), s.monitoredItemsPerSessionLimit(),
			s.monitoredItemsPerSourceLimit(), s.monitoredItemLimit()) >= 2
	},
	"Base Info SemanticChange Bit": func(s *serverConfig) bool { return !s.addrSpace.modelChangeOff },
}

// hasSecurity reports whether the server has an
// ApplicationInstanceCertificate and a SecurityPolicy other than None to use
// it with.
func (s *serverConfig) hasSecurity() bool {
	return s.canSecure() && slices.ContainsFunc(s.enabledSec, func(sec security) bool { return sec.secPolicy != ua.SecurityPolicyURINone })
}

// offersUsers reports whether the server takes a user token other than
// Anonymous: one it offers, has a validator for (without it every token is
// rejected, see EnableAuthMode) and can protect, or may take unprotected
// (AllowUsernameOnNone).
func (s *serverConfig) offersUsers() bool {
	return slices.ContainsFunc(s.enabledAuth, func(a authMode) bool {
		switch a.tokenType {
		case ua.UserTokenTypeUserName:
			return s.usernameValidator != nil && (s.hasSecurity() || s.allowUsernameOnNone)
		case ua.UserTokenTypeCertificate:
			return s.x509UserValidator != nil && s.hasSecurity()
		case ua.UserTokenTypeIssuedToken:
			return s.issuedTokenValidator != nil && s.hasSecurity()
		default:
			return false
		}
	})
}

// offersAnonymous reports whether the server offers the Anonymous user
// token.
func (s *serverConfig) offersAnonymous() bool {
	return slices.ContainsFunc(s.enabledAuth, func(a authMode) bool { return a.tokenType == ua.UserTokenTypeAnonymous })
}

func (s *serverConfig) localeIDArray() []string {
	if len(s.localeIDs) == 0 {
		return slices.Clone(defaultLocaleIDs)
	}
	return slices.Clone(s.localeIDs)
}

// bindServerCapabilities serves the Mandatory ServerCapabilities
// Properties without a value in the node set (OPC 10000-5 §6.3.2):
//
//   - ServerProfileArray and LocaleIdArray from WithServerProfiles and
//     WithLocaleIDs;
//   - MinSupportedSampleRate 0: the "minimum supported sample rate,
//     including 0", and a sampling interval of 0 is supported, as
//     exception-based sampling (reviseSamplingInterval, OPC 10000-4
//     §5.13.1.2);
//   - SoftwareCertificates, the empty array: the server has none.
//
// and the Optional Properties the ConformanceUnits Base Info Server
// Capabilities 2 and Base Info Server Capabilities
// MaxMonitoredItemsQueueSize of OPC 10000-7 expose, from the limits the
// server enforces:
//
//   - MaxArrayLength, "the maximum length of a one or multidimensional
//     array supported by Variables, Method arguments and Event fields", in
//     a multidimensional array "the overall length": [ua.MaxVariantArrayLength],
//     the most elements the decoder accepts in a Variant, the type of every
//     Variable value, Method argument and Event field (Part 6 §5.2.2.16),
//     over all dimensions;
//   - MaxStringLength and MaxByteStringLength, "the maximum number of bytes
//     in Strings and LocalizedText" and "in a ByteString supported by
//     Variables, Method arguments and Event fields": the largest request
//     message the server accepts (requestMessageLimit). A String or
//     ByteString a client writes or passes to a Method is part of a
//     request, and the server refuses a request message larger than that
//     (Part 6 §7.1.2.4, MaxMessageSize of the Acknowledge); the server
//     imposes no other limit on them, so the value is an upper bound: the
//     headers of the request take some of it;
//   - MaxMonitoredItemsQueueSize, "the maximum size of data MonitoredItem
//     queues": the largest QueueSize CreateMonitoredItems and
//     ModifyMonitoredItems grant a data MonitoredItem (maxDataQueueSize);
//
// and the Optional MaxSelectClauseParameters and MaxWhereClauseParameters,
// "the maximum number of EventField SelectClause Parameters" and "of
// EventField WhereClause Parameters the Server can support for an
// EventFilter": the SelectClauses (maxSelectClauses) and the elements of the
// WhereClause (maxFilterElements) of an EventFilter beyond which
// CreateMonitoredItems and ModifyMonitoredItems refuse it
// (largeEventFilter). The elements are what UA-.NETStandard publishes as
// MaxWhereClauseParameters too; the WhereClause also has at most
// maxFilterOperands operands in all;
//
// and the Optional ConformanceUnits, "the set of conformance units the Server
// supports", from WithConformanceUnits or computed (conformanceUnitArray).
func (s *Server) bindServerCapabilities() {
	for _, c := range []struct {
		nodeID uint32
		value  func() any
	}{
		{id.ServerServerCapabilitiesServerProfileArray, func() any { return s.cfg.serverProfileArray() }},
		{id.ServerServerCapabilitiesLocaleIDArray, func() any { return s.cfg.localeIDArray() }},
		{id.ServerServerCapabilitiesMinSupportedSampleRate, func() any { return float64(0) }},
		{id.ServerServerCapabilitiesSoftwareCertificates, func() any { return []*ua.ExtensionObject{} }},
		{id.ServerServerCapabilitiesMaxArrayLength, func() any { return capabilityValue(ua.MaxVariantArrayLength) }},
		{id.ServerServerCapabilitiesMaxStringLength, func() any { return requestMessageLimit() }},
		{id.ServerServerCapabilitiesMaxByteStringLength, func() any { return requestMessageLimit() }},
		{id.ServerServerCapabilitiesMaxMonitoredItemsQueueSize, func() any { return s.cfg.maxDataQueueSize() }},
		{id.ServerServerCapabilitiesMaxSelectClauseParameters, func() any { return uint32(maxSelectClauses) }},
		{id.ServerServerCapabilitiesMaxWhereClauseParameters, func() any { return uint32(maxFilterElements) }},
		{id.ServerServerCapabilitiesConformanceUnits, func() any { return s.cfg.conformanceUnitArray() }},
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

// modellingRules are the ModellingRule Objects of OPC 10000-3 §6.4.4 the
// server supports: those of namespace 0 (§6.4.4.5), which its node sets use.
var modellingRules = []uint32{
	id.ModellingRuleMandatory,
	id.ModellingRuleOptional,
	id.ModellingRuleExposesItsArray,
	id.ModellingRuleOptionalPlaceholder,
	id.ModellingRuleMandatoryPlaceholder,
}

// bindModellingRules lets the ModellingRules Folder of the
// ServerCapabilities organize the ModellingRules: it "is an entry point to
// browse to all ModellingRules supported by the Server. All ModellingRules
// supported by the Server should be able to be browsed starting from this
// Object" (OPC 10000-5 §6.3.2). The node set leaves the Folder empty.
func (s *Server) bindModellingRules() {
	folder := s.ownNode(id.ServerServerCapabilitiesModellingRules)
	if folder == nil {
		return
	}
	for _, nid := range modellingRules {
		if n := s.ownNode(nid); n != nil {
			folder.AddRef(n, RefType(id.Organizes), true)
		}
	}
}

// requestMessageLimit returns the largest request message, in bytes, the
// server accepts: the MaxMessageSize of the Acknowledge of its opc.tcp and
// opc.wss listeners (uacp.DefaultServerACK, Part 6 §7.1.2.4), which is also
// the limit of an opc.https request body (httpsMaxRequestSize, equal by
// default). Zero, which an application may set, is no limit.
func requestMessageLimit() uint32 {
	return uacp.DefaultServerACK.MaxMessageSize
}

// maxDataQueueSize returns the largest queue of a data MonitoredItem: that
// of a durable subscription when durable subscriptions are enabled and
// allow more (reviseDurableQueueSize), else maxMonitoredItemQueueSize
// (reviseQueueSize).
func (s *serverConfig) maxDataQueueSize() uint32 {
	if !s.durable.Disabled {
		return max(s.durable.maxQueueSize(), maxMonitoredItemQueueSize)
	}
	return maxMonitoredItemQueueSize
}
