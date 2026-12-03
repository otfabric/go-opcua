// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// The audit events of certificate management (OPC 10000-12 §7.8.2.12,
// §7.8.2.13, §7.10.26, §7.10.27). Like the other AuditUpdateMethodEventType
// events they have the Object of the call as their SourceNode, and they are
// reported after the call, when no lock is held.

// updateCertificatePrivateKey is the index of the PrivateKey of the
// InputArguments of UpdateCertificate (Part 12 §7.10.5).
const updateCertificatePrivateKey = 5

// pushReport is what the audit of a call of a certificate management method
// needs to know about what it did.
type pushReport struct {
	// certs are the certificates that were validated with their result.
	certs []checkedCert
	// invalidURI is the ApplicationUri that certificates have to have.
	invalidURI string
	// trustLists are the trust lists that changed and slots the
	// certificates.
	trustLists []*certGroup
	slots      []changedCert
}

type checkedCert struct {
	cert  []byte
	check certCheck
}

type changedCert struct {
	group *certGroup
	typ   uint32
}

// checked records the validation of a certificate.
func (r *pushReport) checked(cert []byte, c certCheck) {
	r.certs = append(r.certs, checkedCert{cert, c})
}

// trustListChanged records a trust list that changed.
func (r *pushReport) trustListChanged(g *certGroup) { r.trustLists = append(r.trustLists, g) }

type pushReportKey struct{}

// pushReportOf is the report of the call ctx belongs to.
func pushReportOf(ctx context.Context) *pushReport {
	if r, ok := ctx.Value(pushReportKey{}).(*pushReport); ok {
		return r
	}
	return &pushReport{}
}

// currentCerts returns the certificates of the groups.
func (m *pushManager) currentCerts() map[certKey]string {
	out := map[certKey]string{}
	for _, g := range m.groups {
		types, certs := m.groupCerts(g)
		for i, t := range types {
			out[certKey{g.kind, t}] = string(certs[i].cert)
		}
	}
	return out
}

// reportCerts records the certificates that are not those of before.
func (m *pushManager) reportCerts(r *pushReport, before map[certKey]string) {
	now := m.currentCerts()
	for k := range before {
		if _, ok := now[k]; !ok {
			now[k] = ""
		}
	}
	for k, cert := range now {
		if before[k] != cert {
			r.slots = append(r.slots, changedCert{m.groups[k.group], k.certType})
		}
	}
	slices.SortFunc(r.slots, func(a, b changedCert) int {
		if a.group != b.group {
			return int(a.group.kind) - int(b.group.kind)
		}
		return int(a.typ) - int(b.typ)
	})
}

// auditPush reports the audit events of a call of a certificate management
// method:
//
//   - an AuditCertificateEventType event for a certificate that was refused
//     and for the errors that were ignored ("Suppressed validation errors are
//     always reported via auditing", Part 4 §6.1.3);
//   - a CertificateUpdateRequestedAuditEventType event, "raised when the
//     UpdateCertificate Method is called" (Part 12 §7.10.26), or a
//     TrustListUpdateRequestedAuditEventType event (§7.8.2.12);
//   - a TrustListUpdatedAuditEventType event for each trust list that changed
//     (§7.8.2.13) and a CertificateUpdatedAuditEventType event for each
//     certificate (§7.10.27: "If ApplyChanges affects multiple Certificates
//     then this Event is raised for each changed Certificate");
//   - an AuditUpdateMethodEventType event for the other Methods that modify the
//     state of the server, or were refused, without one of these (changesState).
func (s *Server) auditPush(ctx context.Context, r *pushReport, name string, object, method *ua.NodeID, args, out []*ua.Variant, sc ua.StatusCode) {
	s.securityMethod(ctx, "push", name, method, sc, nil)
	certEvent := s.auditCerts(r)
	if !s.auditing.Load() {
		return
	}
	event := func(auditType uint32, subject string, fields map[string]*ua.NodeID) {
		s.emitMethodAudit(ctx, auditType, name, object, method, subject, args, out, sc, certEvent, fields)
	}
	if name == "UpdateCertificate" {
		// "If a PrivateKey was one of the InputArguments then that argument
		// is set to NULL before generating this Event."
		if validateMethodInputs(s, method, args) != nil {
			// Any of them may be the PrivateKey.
			args = withoutArguments(args)
		}
		args = slices.Clone(args)
		for i := updateCertificatePrivateKey; i < len(args); i++ {
			args[i] = ua.MustVariant(nil)
		}
		event(id.CertificateUpdateRequestedAuditEventType, "", nil)
	}
	if changesTrustList(name) {
		event(id.TrustListUpdateRequestedAuditEventType, "", nil)
	}
	if changesState(name) && len(r.trustLists)+len(r.slots) == 0 {
		event(id.AuditUpdateMethodEventType, "", nil)
	}
	for _, g := range r.trustLists {
		event(id.TrustListUpdatedAuditEventType, "the TrustList of "+g.name, map[string]*ua.NodeID{"TrustListId": g.trustListID()})
	}
	for _, x := range r.slots {
		event(id.CertificateUpdatedAuditEventType, "a certificate of "+x.group.name, map[string]*ua.NodeID{
			"CertificateGroup": x.group.nodeID(),
			"CertificateType":  ua.NewNumericNodeID(0, x.typ),
		})
	}
}

// auditCerts reports the audit events of the certificates that a call
// validated, and logs at Warn the errors that were ignored, auditing on or
// off: "All suppressible errors shall be ignored; however, they may be logged
// as warnings" (Part 12 §7.8.2.5, §7.8.2.6, §7.10.5). It returns the EventId
// of that of the one it was refused for.
func (s *Server) auditCerts(r *pushReport) (certEvent []byte) {
	for _, x := range r.certs {
		s.auditChecked(x.cert, certCheck{suppressed: x.check.suppressed}, "certificate management ignored a suppressible error of a certificate")
		if err := x.check.err; err != nil {
			certEvent = s.auditCertificate(x.cert, err, x.check.status(), r.invalidURI)
		}
	}
	return certEvent
}

// changesTrustList reports whether a Method of TrustListType changes the
// TrustList (Part 12 §7.8.2.12).
func changesTrustList(method string) bool {
	return method == "CloseAndUpdate" || method == "AddCertificate" || method == "RemoveCertificate"
}

// changesState reports whether a Method of ServerConfigurationType without an
// EventType of its own modifies the state of the server: the calls "shall
// generate an audit Event of type AuditUpdateMethodEventType or subtypes of it",
// "for both successful and failed service invocations" (Part 4 §6.5.9).
// CreateSigningRequest is not one of them: its Nonce is entropy of a private
// key.
func changesState(method string) bool {
	switch method {
	case "CreateSelfSignedCertificate", "DeleteCertificate", "ApplyChanges", "CancelChanges", "ResetToServerDefaults":
		return true
	}
	return false
}

// emitMethodAudit reports the audit event of type auditType of the Method name
// of object: of what it changed, or of the call without one.
func (s *Server) emitMethodAudit(ctx context.Context, auditType uint32, name string, object, method *ua.NodeID, changed string, args, out []*ua.Variant, sc ua.StatusCode, certEvent []byte, fields map[string]*ua.NodeID) {
	subject := object.String()
	if n := s.Node(object); n != nil && n.BrowseName() != nil {
		subject = n.BrowseName().Name
	}
	ev := s.methodAuditEvent(ctx, auditType, method, object, subject, args, out, sc)
	msg := name + " of " + subject
	if changed != "" {
		msg += " changed " + changed
	}
	ev.Message = ua.NewLocalizedTextWithLocale(msg+failureDetail(sc, nil, certEvent), "en")
	for k, v := range fields {
		ev.Fields[k] = ua.MustVariant(v)
	}
	s.emitAudit(ev)
}
