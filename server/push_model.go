// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
)

// buildPushModel serves the ServerConfiguration object of namespace 0
// (Part 12 §7.10.3) with its methods, the TransactionDiagnostics and the
// certificate groups with their trust lists and alarms.
func (s *Server) buildPushModel() error {
	m := s.push
	if m == nil || s.Node(ua.NewNumericNodeID(0, id.ServerConfiguration)) == nil {
		return nil
	}
	set := func(nid uint32, v ValueFunc, dynamic *[]*ua.NodeID) {
		if n := s.ownNode(nid); n != nil {
			n.mu.Lock()
			n.setValueFuncLocked(v, n.appVal)
			n.mu.Unlock()
			if dynamic != nil {
				*dynamic = append(*dynamic, n.ID())
			}
		}
	}
	set(id.ServerConfigurationServerCapabilities, static([]string{"NA"}), nil)
	set(id.ServerConfigurationSupportedPrivateKeyFormats, static([]string{"PEM", "PFX"}), nil)
	set(id.ServerConfigurationMaxTrustListSize, static(m.cfg.MaxTrustListSize), nil)
	set(id.ServerConfigurationMulticastDNSEnabled, static(s.cfg.multicast.enabled), nil)
	set(id.ServerConfigurationApplicationURI, func() *ua.DataValue { return DataValueFromValue(s.cfg.applicationURI) }, nil)
	set(id.ServerConfigurationProductURI, func() *ua.DataValue { return DataValueFromValue(s.applicationDescription().ProductURI) }, nil)
	set(id.ServerConfigurationApplicationType, func() *ua.DataValue {
		return DataValueFromValue(int32(s.applicationDescription().ApplicationType))
	}, nil)
	set(id.ServerConfigurationHasSecureElement, static(false), nil)
	set(id.ServerConfigurationInApplicationSetup, static(false), nil)
	for nid, v := range m.diagnosticsValues() {
		set(nid, v, &m.nodes)
	}

	for _, g := range m.groups[:numDefaultGroups] {
		d := g.def
		set(d.certTypes, func() *ua.DataValue { return DataValueFromValue(m.groupTypes(g)) }, &g.nodes)
		set(d.size, func() *ua.DataValue { return DataValueFromValue(uint64(g.trust.Load().size)) }, &g.nodes)
		set(d.openCount, func() *ua.DataValue { return DataValueFromValue(uint16(g.file.OpenCount())) }, &g.nodes)
		set(d.lastUpdate, func() *ua.DataValue {
			return DataValueFromValue(time.Unix(0, g.lastUpdate.Load()).UTC())
		}, &g.nodes)
		set(d.writable, static(true), nil)
		set(d.userWritable, static(true), nil)
		if f := m.cfg.TrustListUpdateFrequency; f > 0 {
			s.addPushProperty(d.trustList, d.updateFrequency, "UpdateFrequency", id.Duration, static(float64(f)/float64(time.Millisecond)))
		}
	}
	set(id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListMaxByteStringLength, static(uint32(maxTrustListRead)), nil)

	type method struct {
		name   string
		method uint32
		h      func(context.Context, *MethodCaller, []*ua.Variant) ([]*ua.Variant, ua.StatusCode)
	}
	register := func(obj uint32, ms []method) {
		for _, x := range ms {
			m.register(ua.NewNumericNodeID(0, obj), ua.NewNumericNodeID(0, x.method), x.name, x.h)
		}
	}
	// GetCertificates and CreateSelfSignedCertificate are optional and not
	// in the standard node set's ServerConfiguration.
	s.addPushMethod(id.ServerConfigurationGetCertificates, "GetCertificates", id.ServerConfigurationTypeGetCertificates)
	s.addPushMethod(id.ServerConfigurationCreateSelfSignedCertificate, "CreateSelfSignedCertificate", id.ServerConfigurationTypeCreateSelfSignedCertificate)
	s.addPushMethod(id.ServerConfigurationDeleteCertificate, "DeleteCertificate", id.ServerConfigurationTypeDeleteCertificate)
	if m.cfg.LegacyMethodPermissions {
		m.logger().Warn("push management: LegacyMethodPermissions: GetCertificates, CreateSelfSignedCertificate and DeleteCertificate without RolePermissions of their own are not restricted to SecurityAdmin; configure their RolePermissions and remove the option")
	} else {
		s.restrictPushMethods()
	}
	register(id.ServerConfiguration, []method{
		{"UpdateCertificate", id.ServerConfigurationUpdateCertificate, m.updateCertificate},
		{"CreateSigningRequest", id.ServerConfigurationCreateSigningRequest, m.createSigningRequest},
		{"CreateSelfSignedCertificate", id.ServerConfigurationCreateSelfSignedCertificate, m.createSelfSignedCertificate},
		{"DeleteCertificate", id.ServerConfigurationDeleteCertificate, m.deleteCertificate},
		{"GetCertificates", id.ServerConfigurationGetCertificates, m.getCertificates},
		{"GetRejectedList", id.ServerConfigurationGetRejectedList, m.getRejectedList},
		{"ApplyChanges", id.ServerConfigurationApplyChanges, m.applyChanges},
		{"CancelChanges", id.ServerConfigurationCancelChanges, m.cancelChanges},
		{"ResetToServerDefaults", id.ServerConfigurationResetToServerDefaults, m.resetToServerDefaults},
	})
	m.buildCustomGroups()
	for _, g := range m.groups {
		gm := func(f func(context.Context, *MethodCaller, *certGroup, []*ua.Variant) ([]*ua.Variant, ua.StatusCode)) func(context.Context, *MethodCaller, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			return func(ctx context.Context, c *MethodCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
				return f(ctx, c, g, args)
			}
		}
		handlers := map[string]func(context.Context, *MethodCaller, []*ua.Variant) ([]*ua.Variant, ua.StatusCode){
			"Open":              gm(m.fileOpen),
			"OpenWithMasks":     gm(m.fileOpenWithMasks),
			"Close":             gm(m.fileMethod("Close")),
			"Read":              gm(m.fileMethod("Read")),
			"Write":             gm(m.fileMethod("Write")),
			"GetPosition":       gm(m.fileMethod("GetPosition")),
			"SetPosition":       gm(m.fileMethod("SetPosition")),
			"CloseAndUpdate":    gm(m.fileCloseAndUpdate),
			"AddCertificate":    gm(m.addCertificate),
			"RemoveCertificate": gm(m.removeCertificate),
		}
		if g.trustList == nil {
			continue
		}
		for _, x := range trustListDecls {
			// The method of the instance of a default group, the method of
			// CertificateGroupType that a group of the application
			// references.
			mid := x.method
			if d := g.def; d != nil {
				mid = d.methodID(x.name)
			}
			if g.file.Method(x.name) != nil {
				// Its audit events, also of a call that method refuses.
				g.file.registerFileMethod(g.trustList, ua.NewNumericNodeID(0, mid), x.name, m.method(x.name, handlers[x.name]), methodModule)
				continue
			}
			m.register(g.trustList, ua.NewNumericNodeID(0, mid), x.name, handlers[x.name])
		}
	}
	if m.cfg.Alarms != nil {
		if err := m.buildAlarms(); err != nil {
			return fmt.Errorf("server: certificate alarms: %w", err)
		}
	}
	return nil
}

// pushAddedMethods are the certificate management Methods of ServerConfiguration
// that the standard NodeSet has no RolePermissions for: those the library adds
// (addPushMethod).
var pushAddedMethods = []uint32{
	id.ServerConfigurationGetCertificates,
	id.ServerConfigurationCreateSelfSignedCertificate,
	id.ServerConfigurationDeleteCertificate,
}

// restrictPushMethods gives the Methods of pushAddedMethods the RolePermissions
// that namespace 0 has for UpdateCertificate, the SecurityAdmin's (Part 12 §7.2),
// unless they have RolePermissions or namespace 0 DefaultRolePermissions, so that
// all certificate management Methods are restricted alike and the Authorizer of
// PushManagement decides about the calls that the RolePermissions allow.
func (s *Server) restrictPushMethods() {
	def := DefaultNodePermissions[id.ServerConfigurationUpdateCertificate]
	perms := make([]*ua.RolePermissionType, len(def.RolePermissions))
	for i := range def.RolePermissions {
		rp := def.RolePermissions[i]
		perms[i] = &rp
	}
	for _, mid := range pushAddedMethods {
		s.SetRolePermissionsUnlessConfigured(ua.NewNumericNodeID(0, mid), perms)
	}
}

// addPushProperty adds a Property with a standard NodeId to a node of
// ServerConfiguration that the standard node set does not have.
func (s *Server) addPushProperty(parent, nid uint32, name string, dataType uint32, v ValueFunc) {
	p := s.ownNode(parent)
	if p == nil || s.Node(ua.NewNumericNodeID(0, nid)) != nil {
		return
	}
	n := NewNode(ua.NewNumericNodeID(0, nid), Attributes{
		ua.AttributeIDNodeClass:       DataValueFromValue(uint32(ua.NodeClassVariable)),
		ua.AttributeIDBrowseName:      DataValueFromValue(&ua.QualifiedName{Name: name}),
		ua.AttributeIDDisplayName:     DataValueFromValue(attrs.DisplayName(name, "")),
		ua.AttributeIDDescription:     DataValueFromValue(&ua.LocalizedText{}),
		ua.AttributeIDDataType:        DataValueFromValue(ua.NewNumericExpandedNodeID(0, dataType)),
		ua.AttributeIDValueRank:       DataValueFromValue(int32(-1)),
		ua.AttributeIDAccessLevel:     DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead)),
		ua.AttributeIDUserAccessLevel: DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead)),
	}, nil, v)
	s.ns0().AddNode(n)
	if t := s.Node(ua.NewNumericNodeID(0, id.PropertyType)); t != nil {
		n.AddRef(t, RefType(id.HasTypeDefinition), true)
	}
	linkChild(p, n, id.HasProperty)
}

// addPushMethod adds a method of ServerConfigurationType to the
// ServerConfiguration object, with the standard NodeId of the instance and
// the arguments of the type's method.
func (s *Server) addPushMethod(nid uint32, name string, decl uint32) {
	obj := s.ownNode(id.ServerConfiguration)
	if obj == nil || s.Node(ua.NewNumericNodeID(0, nid)) != nil {
		return
	}
	mn := NewNode(ua.NewNumericNodeID(0, nid), Attributes{
		ua.AttributeIDNodeClass:      DataValueFromValue(uint32(ua.NodeClassMethod)),
		ua.AttributeIDBrowseName:     DataValueFromValue(&ua.QualifiedName{Name: name}),
		ua.AttributeIDDisplayName:    DataValueFromValue(attrs.DisplayName(name, "")),
		ua.AttributeIDDescription:    DataValueFromValue(&ua.LocalizedText{}),
		ua.AttributeIDExecutable:     DataValueFromValue(true),
		ua.AttributeIDUserExecutable: DataValueFromValue(true),
	}, nil, nil)
	s.ns0().AddNode(mn)
	linkChild(obj, mn, id.HasComponent)
	// The InputArguments and OutputArguments of the instance are those of
	// the declaration, with the NodeIds that follow the method's.
	dn := s.Node(ua.NewNumericNodeID(0, decl))
	if dn == nil {
		return
	}
	next := nid
	for _, name := range []string{"InputArguments", "OutputArguments"} {
		var arg *Node
		for _, r := range dn.refsSnapshot() {
			if r != nil && r.IsForward && r.BrowseName != nil && r.BrowseName.Name == name && r.NodeID != nil {
				arg = s.Node(r.NodeID.NodeID)
			}
		}
		if arg == nil {
			continue
		}
		next++
		dv := arg.Value()
		if dv == nil || dv.Value == nil {
			continue
		}
		s.addArgumentsProperty(mn, next, name, dv.Value)
	}
}

// addArgumentsProperty adds an InputArguments or OutputArguments Property
// to a method node.
func (s *Server) addArgumentsProperty(method *Node, nid uint32, name string, v *ua.Variant) {
	n := NewNode(ua.NewNumericNodeID(0, nid), Attributes{
		ua.AttributeIDNodeClass:       DataValueFromValue(uint32(ua.NodeClassVariable)),
		ua.AttributeIDBrowseName:      DataValueFromValue(&ua.QualifiedName{Name: name}),
		ua.AttributeIDDisplayName:     DataValueFromValue(attrs.DisplayName(name, "")),
		ua.AttributeIDDescription:     DataValueFromValue(&ua.LocalizedText{}),
		ua.AttributeIDDataType:        DataValueFromValue(ua.NewNumericExpandedNodeID(0, id.Argument)),
		ua.AttributeIDValueRank:       DataValueFromValue(int32(1)),
		ua.AttributeIDAccessLevel:     DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead)),
		ua.AttributeIDUserAccessLevel: DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead)),
	}, nil, func() *ua.DataValue { return &ua.DataValue{EncodingMask: ua.DataValueValue, Value: v} })
	s.ns0().AddNode(n)
	if t := s.Node(ua.NewNumericNodeID(0, id.PropertyType)); t != nil {
		n.AddRef(t, RefType(id.HasTypeDefinition), true)
	}
	linkChild(method, n, id.HasProperty)
}
