// SPDX-License-Identifier: MIT

package gdsserver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/gds/gdsmethod"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
	"github.com/otfabric/go-opcua/uapolicy"
)

// clockSkew is how far before the issuance the validity of an issued
// certificate starts.
const clockSkew = time.Hour

// maxDomainNames bounds the DomainNames of StartNewKeyPairRequest.
const maxDomainNames = 32

// outOfRange is Bad_InvalidArgument for arguments of m that are not valid.
func outOfRange(ctx context.Context, m *uamethod.Method, arguments ...string) ua.StatusCode {
	return methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, m, arguments...)
}

// certType returns the certificate type of a group a request asks for:
// the first type of the group for a null NodeId. A group that issues no
// certificates (the DefaultUserTokenGroup) has none. Another CertificateTypeId
// of a call of m is Bad_InvalidArgument.
func (g *GDS) certType(ctx context.Context, m *uamethod.Method, gr *group, n *ua.NodeID) (*certType, ua.StatusCode) {
	if len(gr.types) == 0 {
		return nil, outOfRange(ctx, m, "CertificateGroupId")
	}
	if isNull(n) {
		return certTypes[gr.types[0]], ua.StatusOK
	}
	if n.Namespace() != 0 || !slices.Contains(gr.types, n.IntID()) {
		return nil, outOfRange(ctx, m, "CertificateTypeId")
	}
	return certTypes[n.IntID()], ua.StatusOK
}

// target returns the group and the certificate type a certificate request
// names in a call of m, and notes them for its audit event.
func (g *GDS) target(ctx context.Context, c *caller, m *uamethod.Method, groupID, typeID *ua.NodeID) (*group, *certType, ua.StatusCode) {
	gr := g.groupOf(groupID)
	if gr == nil {
		return nil, nil, outOfRange(ctx, m, "CertificateGroupId")
	}
	c.auditGroup = g.node(gr.node)
	ct, sc := g.certType(ctx, m, gr, typeID)
	if sc != ua.StatusOK {
		return nil, nil, sc
	}
	c.auditType = ua.NewNumericNodeID(0, ct.id)
	return gr, ct, ua.StatusOK
}

// pruneRequestsLocked drops the requests older than RequestLifetime.
func (g *GDS) pruneRequestsLocked(ctx context.Context) {
	limit := g.at.Add(-g.cfg.RequestLifetime)
	for id, r := range g.reqs {
		if g.issuing[id] || !r.Created.Before(limit) {
			continue
		}
		if err := g.unlocked(ctx, func(ctx context.Context) error { return g.store.DeleteRequest(ctx, id) }); err != nil {
			g.log.Warn("gds: deleting an expired request failed", "error", err)
			continue
		}
		delete(g.reqs, id)
	}
	for id := range g.done {
		if err := g.unlocked(ctx, func(ctx context.Context) error { return g.store.DeleteRequest(ctx, id) }); err != nil {
			// The others wait for the next time: a failing Store is not
			// written once per completed request.
			g.log.Warn("gds: deleting a completed request failed", "error", err)
			break
		}
		delete(g.done, id)
	}
}

// addRequestLocked stores a new request of the application, made by the
// caller c, and returns its RequestId. What the certificate gets of the record
// is fixed now (Request.ApplicationURI, ApplicationName), and so is the client
// certificate that FinishRequest must be called with (Request.ClientCertificateHash,
// Part 12 §7.9.5). A caller without one, a session of opc.https, whose channel
// carries no certificate, could never finish the request: it is refused with
// Bad_UserAccessDenied.
func (g *GDS) addRequestLocked(ctx context.Context, c *caller, app *Application, req *Request) (*ua.NodeID, ua.StatusCode) {
	if c.cert == nil {
		return nil, ua.StatusBadUserAccessDenied
	}
	g.pruneRequestsLocked(ctx)
	n := 0
	for _, r := range g.reqs {
		if r.ApplicationID == app.ID {
			n++
		}
	}
	if n >= g.cfg.MaxRequests || n+len(g.unexpiredLocked(app)) >= g.cfg.MaxCertificates {
		return nil, ua.StatusBadTooManyOperations
	}
	req.ID = uuid.NewString()
	req.ApplicationID = app.ID
	req.Created = g.at
	req.ApplicationURI = app.Record.ApplicationURI
	req.ApplicationName = firstName(app.Record)
	req.ClientCertificateHash = certBinding(c.cert)
	if g.cfg.AutoApprove && g.authorizedLocked(app, req) {
		req.State, req.Approval = RequestApproved, ApprovalRenewal
	}
	if err := g.unlocked(ctx, func(ctx context.Context) error { return g.store.PutRequest(ctx, req) }); err != nil {
		g.log.Warn("gds: storing the request failed", "error", err)
		return nil, ua.StatusBadInternalError
	}
	g.reqs[req.ID] = req
	g.log.Info("gds: certificate request", "application_id", req.ApplicationID, "request_id", req.ID, "state", req.State,
		"approval", req.Approval)
	return g.guidNode(req.ID), ua.StatusOK
}

// firstName returns the first ApplicationName of a record, "" if it has none.
func firstName(rec *gds.ApplicationRecord) string {
	if len(rec.ApplicationNames) > 0 && rec.ApplicationNames[0] != nil {
		return rec.ApplicationNames[0].Text
	}
	return ""
}

// authorizedLocked reports whether Config.AutoApprove may approve a request:
// the application has a certificate of the group and type of the request
// that the GDS issued with an approval that authorizes (Approval.authorizes),
// that is neither revoked nor expired, and that carries everything the
// certificate of the request gets: the ApplicationUri, the subject and each
// host name and IP address. What the record says now authorizes nothing.
func (g *GDS) authorizedLocked(app *Application, req *Request) bool {
	l, err := leafOf(req)
	if err != nil {
		return false
	}
	// The subject of a certificate is its RDNSequence as the template has it
	// (crypto/x509).
	subject, err := asn1.Marshal(l.subject.ToRDNSequence())
	if err != nil {
		return false
	}
	now := g.at
	for _, ic := range g.validIssuedLocked(app, g.groupByKey(req.CertificateGroup)) {
		if !ic.Approval.authorizes() || ic.CertificateType != req.CertificateType {
			continue
		}
		cert, _ := uapolicy.ParseCertificate(ic.Certificate)
		if now.After(cert.NotAfter) || !bytes.Equal(cert.RawSubject, subject) || !slices.Contains(certURIs(cert), l.uri) {
			continue
		}
		if !slices.ContainsFunc(l.dns, func(d string) bool {
			return !slices.ContainsFunc(cert.DNSNames, func(c string) bool { return strings.EqualFold(c, d) })
		}) && !slices.ContainsFunc(l.ips, func(ip net.IP) bool {
			return !slices.ContainsFunc(cert.IPAddresses, ip.Equal)
		}) {
			return true
		}
	}
	return false
}

// parseCSR parses a PKCS #10 request, with the keys of every certificate
// type (Brainpool and Ed448 included), and checks its signature.
func parseCSR(der []byte) (*x509.CertificateRequest, error) {
	csr, err := uapolicy.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	if err := uapolicy.CheckCertificateRequestSignature(csr); err != nil {
		return nil, err
	}
	return csr, nil
}

// startSigningRequest is StartSigningRequest (OPC 10000-12 §7.9.3): the
// CertificateAuthorityAdmin role or the application itself, over an
// encrypted channel. The request must have a key of the certificate type
// and carry the ApplicationUri of the application (an HTTPS certificate
// request may have no URI).
func (g *GDS) startSigningRequest(ctx context.Context, c *caller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	if sc := c.channelCheck(true); sc != ua.StatusOK {
		return nil, sc
	}
	var in gdsmethod.CertificateDirectoryTypeStartSigningRequestInput
	if sc := methodargs.Unpack(ctx, gdsmethod.CertificateDirectoryTypeStartSigningRequest, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	der := in.CertificateRequest
	if sc := g.lockChange(ctx); sc != ua.StatusOK {
		return nil, sc
	}
	defer g.unlockChange()
	gr, ct, sc := g.target(ctx, c, gdsmethod.CertificateDirectoryTypeStartSigningRequest, in.CertificateGroupID, in.CertificateTypeID)
	if sc != ua.StatusOK {
		return nil, sc
	}
	app, sc := g.authorizeAppLocked(c, g.guidOf(in.ApplicationID), g.isCAAdmin(c))
	if sc != ua.StatusOK {
		return nil, sc
	}
	if !isNormal(app.Record.ApplicationURI) {
		return nil, ua.StatusBadRequestNotAllowed
	}
	csr, err := parseCSR(der)
	if err != nil || !ct.accepts(csr.PublicKey) {
		return nil, outOfRange(ctx, gdsmethod.CertificateDirectoryTypeStartSigningRequest, "CertificateRequest")
	}
	if g.cas[ct.issuerFor(csr.PublicKey)] == nil {
		// "The signing algorithm, public algorithm or public key size are not
		// supported by the CertificateManager."
		return nil, ua.StatusBadNotSupported
	}
	uris := make([]string, len(csr.URIs))
	for i, u := range csr.URIs {
		uris[i] = u.String()
	}
	if !slices.Contains(uris, app.Record.ApplicationURI) && (gr.key != GroupHTTPS || len(uris) > 0) {
		return nil, ua.StatusBadCertificateURIInvalid
	}
	hosts, sc := recordHosts(app.Record)
	if sc != ua.StatusOK {
		return nil, sc
	}
	rid, sc := g.addRequestLocked(ctx, c, app, &Request{
		CertificateType:    ct.id,
		CertificateGroup:   gr.key,
		CertificateRequest: slices.Clone(der),
		DomainNames:        hosts,
	})
	if sc != ua.StatusOK {
		return nil, sc
	}
	out := gdsmethod.CertificateDirectoryTypeStartSigningRequestOutput{RequestID: rid}
	return out.Pack(), ua.StatusOK
}

// recordHosts returns the host names and IP addresses of the DiscoveryUrls
// of an application record, the names a certificate issued for it gets
// unless the request names others. A wildcard host is refused: the CA only
// certifies names of the application (Part 12 §7.9.4).
func recordHosts(rec *gds.ApplicationRecord) ([]string, ua.StatusCode) {
	dns, ips := hostsOf(rec.DiscoveryURLs)
	hosts := make([]string, 0, len(dns)+len(ips))
	for _, d := range dns {
		if strings.ContainsAny(d, " /\\*") {
			return nil, ua.StatusBadInvalidArgument
		}
		hosts = append(hosts, d)
	}
	for _, ip := range ips {
		hosts = append(hosts, ip.String())
	}
	return hosts, ua.StatusOK
}

// validSubjectName reports a SubjectName parseSubjectName accepts.
func validSubjectName(s string) bool {
	_, err := parseSubjectName(s)
	return err == nil
}

// startNewKeyPairRequest is StartNewKeyPairRequest (OPC 10000-12 §7.9.4): the
// CertificateAuthorityAdmin role or the application itself, over an
// encrypted channel. The application itself may only ask for the host
// names of its discovery URLs. The private key format is PEM (PKCS #8,
// encrypted with the password if one is given) or PFX (PKCS #12 with the
// certificate and its issuer, protected with the password).
func (g *GDS) startNewKeyPairRequest(ctx context.Context, c *caller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	if sc := c.channelCheck(true); sc != ua.StatusOK {
		return nil, sc
	}
	var in gdsmethod.CertificateDirectoryTypeStartNewKeyPairRequestInput
	if sc := methodargs.Unpack(ctx, gdsmethod.CertificateDirectoryTypeStartNewKeyPairRequest, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	subject, domains, format, password := in.SubjectName, in.DomainNames, in.PrivateKeyFormat, in.PrivateKeyPassword
	if sc := g.lockChange(ctx); sc != ua.StatusOK {
		return nil, sc
	}
	defer g.unlockChange()
	gr, ct, sc := g.target(ctx, c, gdsmethod.CertificateDirectoryTypeStartNewKeyPairRequest, in.CertificateGroupID, in.CertificateTypeID)
	if sc != ua.StatusOK {
		return nil, sc
	}
	admin := g.isCAAdmin(c)
	app, sc := g.authorizeAppLocked(c, g.guidOf(in.ApplicationID), admin)
	if sc != ua.StatusOK {
		return nil, sc
	}
	if !isNormal(app.Record.ApplicationURI) {
		return nil, ua.StatusBadRequestNotAllowed
	}
	switch {
	case format == "" || strings.EqualFold(format, gds.PrivateKeyFormatPEM):
		format = gds.PrivateKeyFormatPEM
	case strings.EqualFold(format, gds.PrivateKeyFormatPFX):
		format = gds.PrivateKeyFormatPFX
	default:
		return nil, outOfRange(ctx, gdsmethod.CertificateDirectoryTypeStartNewKeyPairRequest, "PrivateKeyFormat")
	}
	var bad []string
	if !validString(subject) || subject != "" && !validSubjectName(subject) {
		bad = append(bad, "SubjectName")
	}
	if !validString(password) {
		bad = append(bad, "PrivateKeyPassword")
	}
	if len(domains) > maxDomainNames {
		bad = append(bad, "DomainNames")
	}
	if bad != nil {
		return nil, outOfRange(ctx, gdsmethod.CertificateDirectoryTypeStartNewKeyPairRequest, bad...)
	}
	dns, ips := hostsOf(app.Record.DiscoveryURLs)
	for _, d := range domains {
		if d == "" || len(d) > 253 || strings.ContainsAny(d, " /\\*") {
			return nil, outOfRange(ctx, gdsmethod.CertificateDirectoryTypeStartNewKeyPairRequest, "DomainNames")
		}
		if !admin && !slices.ContainsFunc(dns, func(h string) bool { return strings.EqualFold(h, d) }) &&
			!slices.ContainsFunc(ips, func(ip net.IP) bool { return ip.Equal(net.ParseIP(d)) }) {
			return nil, ua.StatusBadUserAccessDenied
		}
	}
	if len(domains) == 0 {
		if domains, sc = recordHosts(app.Record); sc != ua.StatusOK {
			return nil, sc
		}
	}
	rid, sc := g.addRequestLocked(ctx, c, app, &Request{
		CertificateType:    ct.id,
		CertificateGroup:   gr.key,
		SubjectName:        subject,
		DomainNames:        slices.Clone(domains),
		PrivateKeyFormat:   format,
		PrivateKeyPassword: password,
	})
	if sc != ua.StatusOK {
		return nil, sc
	}
	out := gdsmethod.CertificateDirectoryTypeStartNewKeyPairRequestOutput{RequestID: rid}
	return out.Pack(), ua.StatusOK
}

// finishRequest is FinishRequest (OPC 10000-12 §7.9.5): the
// CertificateAuthorityAdmin role or the application itself, over an
// encrypted channel, with the client certificate the request was made with
// ("the Client Certificate shall be the same as the one used to call
// StartSigningRequest or StartNewKeyPairRequest"), otherwise
// Bad_UserAccessDenied. It issues the certificate of an approved request and
// removes the request: Bad_NothingToDo while the request waits for
// approval, Bad_RequestNotAllowed when it was rejected (or is of a record that
// gets no certificate, see isNormal) and
// Bad_InvalidArgument for an unknown or completed request. The rights of the
// caller, and the request, are those when the certificate is issued; the
// certificate is what the request fixed (leafOf), whatever the record says
// meanwhile.
func (g *GDS) finishRequest(ctx context.Context, c *caller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	if sc := c.channelCheck(true); sc != ua.StatusOK {
		return nil, sc
	}
	var in gdsmethod.CertificateDirectoryTypeFinishRequestInput
	if sc := methodargs.Unpack(ctx, gdsmethod.CertificateDirectoryTypeFinishRequest, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	rid := g.guidOf(in.RequestID)

	req, sc := g.startIssuing(ctx, c, in.ApplicationID, rid)
	if sc != ua.StatusOK {
		return nil, sc
	}

	// Key generation and signing happen without the lock (g.cas does not
	// change after Attach, nor do the certificate and key of a CA). The
	// request is no longer being issued when this returns, also when what
	// follows panics or ends the goroutine.
	locked := false
	defer func() {
		if !locked {
			g.mu.Lock() // no clock: this ends the issuing, also after a failure
			defer g.mu.Unlock()
		} else {
			defer g.unlockChange()
		}
		delete(g.issuing, rid)
	}()
	certDER, keyPEM, issuer, sc := g.issue(req)
	if sc != ua.StatusOK {
		return nil, sc
	}
	if g.issued != nil {
		g.issued()
	}

	if sc := g.lockChange(ctx); sc != ua.StatusOK {
		return nil, sc
	}
	locked = true
	app, sc := g.authorizeAppLocked(c, g.guidOf(in.ApplicationID), g.isCAAdmin(c))
	if sc != ua.StatusOK {
		// Unregistered meanwhile, or the certificate of the caller was revoked.
		return nil, sc
	}
	if g.reqs[rid] == nil {
		// Expired or dropped meanwhile.
		return nil, outOfRange(ctx, gdsmethod.CertificateDirectoryTypeFinishRequest, "RequestId")
	}
	app = cloneApplication(app)
	app.Certificates = append(g.unexpiredLocked(app), &IssuedCertificate{CertificateType: req.CertificateType, Certificate: certDER,
		CertificateGroup: req.CertificateGroup, Approval: req.Approval, RequestID: rid})
	// The application with the certificate is the commit: the request is
	// completed with it (IssuedCertificate.RequestID). A deletion of the
	// request that fails is made again later (done), also after a restart.
	if sc := g.putApplicationLocked(ctx, app, nil); sc != ua.StatusOK {
		return nil, sc
	}
	delete(g.reqs, rid)
	if err := g.unlocked(ctx, func(ctx context.Context) error { return g.store.DeleteRequest(ctx, rid) }); err != nil {
		g.log.Warn("gds: deleting the completed request failed; it is deleted again later", "error", err)
		g.done[rid] = true
	}
	g.log.Info("gds: certificate issued", "application_uri", app.Record.ApplicationURI, "request_id", rid)
	out := gdsmethod.CertificateDirectoryTypeFinishRequestOutput{
		Certificate:        certDER,
		PrivateKey:         keyPEM,
		IssuerCertificates: [][]byte{slices.Clone(issuer.cert.Raw)},
	}
	return out.Pack(), ua.StatusOK
}

// startIssuing checks, under the lock, that the caller of FinishRequest may
// complete the request rid of the application appID now, with the client
// certificate the request was made with, and marks it as being issued. It returns a copy of the request. The lock is released with
// defer: the checks call Config.SelfAdmin, which may panic or end the
// goroutine.
func (g *GDS) startIssuing(ctx context.Context, c *caller, appID *ua.NodeID, rid string) (*Request, ua.StatusCode) {
	if sc := g.lockChange(ctx); sc != ua.StatusOK {
		return nil, sc
	}
	defer g.unlockChange()
	app, sc := g.authorizeAppLocked(c, g.guidOf(appID), g.isCAAdmin(c))
	if sc != ua.StatusOK {
		return nil, sc
	}
	g.pruneRequestsLocked(ctx)
	req := g.reqs[rid]
	if req != nil && req.ApplicationID == app.ID {
		c.auditGroup = g.node(g.groupByKey(req.CertificateGroup).node)
		c.auditType = ua.NewNumericNodeID(0, req.CertificateType)
	}
	switch {
	case req == nil || req.ApplicationID != app.ID:
		return nil, outOfRange(ctx, gdsmethod.CertificateDirectoryTypeFinishRequest, "RequestId")
	case !req.boundTo(c.cert):
		// Part 12 §7.9.5; a request stored by an earlier version, which
		// recorded no client certificate, is refused as well.
		return nil, ua.StatusBadUserAccessDenied
	case req.State == RequestPending || g.issuing[rid]:
		return nil, ua.StatusBadNothingToDo
	case req.State == RequestRejected || !isNormal(app.Record.ApplicationURI):
		return nil, ua.StatusBadRequestNotAllowed
	}
	g.issuing[rid] = true
	return cloneRequest(req), ua.StatusOK
}

// certBinding returns what Request.ClientCertificateHash records of a client
// certificate: the SHA-256 digest of its DER encoding.
func certBinding(cert *x509.Certificate) []byte {
	sum := sha256.Sum256(cert.Raw)
	return sum[:]
}

// boundTo reports whether the request was made with the client certificate
// cert (Part 12 §7.9.5). A request without a recorded certificate, or a caller
// without one, is bound to none.
func (r *Request) boundTo(cert *x509.Certificate) bool {
	return cert != nil && len(r.ClientCertificateHash) == sha256.Size &&
		subtle.ConstantTimeCompare(r.ClientCertificateHash, certBinding(cert)) == 1
}

// newKey makes the key of a new key pair request: of the certificate type,
// for an HTTPS certificate RSA, or ECDSA on P-256 or P-384 when the GDS has
// no RSA CA.
func (g *GDS) newKey(ct *certType) (crypto.Signer, error) {
	if ct.issuer == "" && g.cas["RSA"] == nil {
		if g.cas["NistP256"] != nil {
			return genECDSA(elliptic.P256())(0)
		}
		return genECDSA(elliptic.P384())(0)
	}
	return ct.generate(g.cfg.RSAKeySize)
}

// leafOf returns the certificate of a request, without its validity and,
// for a new key pair, its key: all of it as the request fixed it when it
// was made (DomainNames, ApplicationURI, ApplicationName, the subject), not
// as the record is now.
func leafOf(req *Request) (*leaf, error) {
	l := &leaf{uri: req.ApplicationURI}
	for _, d := range req.DomainNames {
		if ip := net.ParseIP(d); ip != nil {
			l.ips = append(l.ips, ip)
		} else {
			l.dns = append(l.dns, d)
		}
	}
	if len(req.CertificateRequest) > 0 {
		csr, err := parseCSR(req.CertificateRequest)
		if err != nil {
			return nil, err
		}
		l.pub = csr.PublicKey
		l.subject = csr.Subject
	} else {
		l.subject, _ = parseSubjectName(req.SubjectName)
	}
	if len(l.subject.Names) == 0 && l.subject.CommonName == "" && len(l.subject.Organization) == 0 {
		l.subject = pkix.Name{CommonName: req.ApplicationName}
	}
	return l, nil
}

// issue makes the certificate (and for a new key pair request the private
// key, encoded) of an approved request, and returns the CA that signed it.
func (g *GDS) issue(req *Request) (certDER, keyData []byte, issuer *ca, sc ua.StatusCode) {
	ct := certTypes[req.CertificateType]
	l, err := leafOf(req)
	if err != nil {
		return nil, nil, nil, ua.StatusBadInvalidArgument
	}
	now := g.now()
	l.notBefore, l.notAfter = now.Add(-clockSkew), now.Add(g.cfg.CertificateLifetime)
	var key crypto.Signer
	if l.pub == nil {
		if key, err = g.newKey(ct); err != nil {
			g.log.Warn("gds: key generation failed", "error", err)
			return nil, nil, nil, ua.StatusBadInternalError
		}
		l.pub = key.Public()
	}
	issuer = g.cas[ct.issuerFor(l.pub)]
	if issuer == nil {
		// The CA of an HTTPS key the GDS does not have (checked by
		// StartSigningRequest).
		return nil, nil, nil, ua.StatusBadInvalidArgument
	}
	certDER, err = issuer.issue(l)
	if err != nil {
		g.log.Warn("gds: signing the certificate failed", "error", err)
		return nil, nil, nil, ua.StatusBadInternalError
	}
	if key != nil {
		if req.PrivateKeyFormat == gds.PrivateKeyFormatPFX {
			keyData, err = uapolicy.EncodePFX(key, [][]byte{certDER, issuer.cert.Raw}, req.PrivateKeyPassword)
		} else {
			keyData, err = gds.EncodePrivateKey(gds.PrivateKeyFormatPEM, key, req.PrivateKeyPassword)
		}
		if err != nil {
			g.log.Warn("gds: encoding the private key failed", "error", err)
			return nil, nil, nil, ua.StatusBadInternalError
		}
	}
	return certDER, keyData, issuer, ua.StatusOK
}

// revokeLocked revokes issued certificates: their CAs list them, each in one
// new CRL.
func (g *GDS) revokeLocked(ctx context.Context, ics ...*IssuedCertificate) ua.StatusCode {
	byCA := make(map[string][]*x509.Certificate)
	for _, ic := range ics {
		if ic.Revoked {
			continue
		}
		cert, err := uapolicy.ParseCertificate(ic.Certificate)
		if err != nil {
			return ua.StatusBadCertificateInvalid
		}
		// Of a CA the GDS no longer has: nothing to revoke with.
		for _, name := range g.caNamesLocked() {
			if c := g.cas[name]; c.issues(cert) {
				if !c.isRevoked(cert) {
					byCA[name] = append(byCA[name], cert)
				}
				break
			}
		}
	}
	for name, certs := range byCA {
		c := g.cas[name]
		add := make([]*RevokedCertificate, len(certs))
		for i, cert := range certs {
			add[i] = &RevokedCertificate{SerialNumber: cert.SerialNumber.Bytes(), RevokedAt: g.at.UTC(), NotAfter: cert.NotAfter}
		}
		if err := g.newCRLLocked(ctx, c, false, add...); err != nil {
			g.log.Warn("gds: a new CRL failed", "issuer", name, "error", err)
			return ua.StatusBadInternalError
		}
		g.trustChanged()
	}
	return ua.StatusOK
}

// unexpiredLocked returns the certificates issued to an application that have
// not expired.
func (g *GDS) unexpiredLocked(app *Application) []*IssuedCertificate {
	now := g.at
	out := make([]*IssuedCertificate, 0, len(app.Certificates))
	for _, ic := range app.Certificates {
		if cert, err := uapolicy.ParseCertificate(ic.Certificate); err == nil && now.After(cert.NotAfter) {
			continue
		}
		out = append(out, ic)
	}
	return out
}

// revokeCertificate is RevokeCertificate (OPC 10000-12 §7.9.6): the
// CertificateAuthorityAdmin role. The certificate must be one the GDS
// issued to the application, whose open requests end: the application that
// has another certificate, or an administrator, makes new ones.
func (g *GDS) revokeCertificate(ctx context.Context, c *caller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	if sc := c.channelCheck(false); sc != ua.StatusOK {
		return nil, sc
	}
	var in gdsmethod.CertificateDirectoryTypeRevokeCertificateInput
	if sc := methodargs.Unpack(ctx, gdsmethod.CertificateDirectoryTypeRevokeCertificate, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	der := in.Certificate
	if !g.isCAAdmin(c) {
		return nil, ua.StatusBadUserAccessDenied
	}
	if sc := g.lockChange(ctx); sc != ua.StatusOK {
		return nil, sc
	}
	defer g.unlockChange()
	app, sc := g.authorizeAppLocked(c, g.guidOf(in.ApplicationID), true)
	if sc != ua.StatusOK {
		return nil, sc
	}
	i := slices.IndexFunc(app.Certificates, func(ic *IssuedCertificate) bool { return bytes.Equal(ic.Certificate, der) })
	if i < 0 {
		return nil, outOfRange(ctx, gdsmethod.CertificateDirectoryTypeRevokeCertificate, "Certificate")
	}
	if app.Certificates[i].Revoked {
		return nil, ua.StatusOK
	}
	if sc := g.dropRequestsLocked(ctx, app.ID); sc != ua.StatusOK {
		return nil, sc
	}
	if sc := g.revokeLocked(ctx, app.Certificates[i]); sc != ua.StatusOK {
		return nil, sc
	}
	app = cloneApplication(app)
	app.Certificates[i].Revoked = true
	if sc := g.putApplicationLocked(ctx, app, nil); sc != ua.StatusOK {
		return nil, sc
	}
	g.log.Info("gds: certificate revoked", "application_uri", app.Record.ApplicationURI)
	return nil, ua.StatusOK
}

// getCertificateGroups is GetCertificateGroups (OPC 10000-12 §7.9.7): the
// groups of the application (see groupsOf).
func (g *GDS) getCertificateGroups(ctx context.Context, c *caller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	var in gdsmethod.CertificateDirectoryTypeGetCertificateGroupsInput
	if sc := methodargs.Unpack(ctx, gdsmethod.CertificateDirectoryTypeGetCertificateGroups, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	g.lock()
	defer g.mu.Unlock()
	app, sc := g.authorizeAppLocked(c, g.guidOf(in.ApplicationID), g.isCAAdmin(c))
	if sc != ua.StatusOK {
		return nil, sc
	}
	var out gdsmethod.CertificateDirectoryTypeGetCertificateGroupsOutput
	for _, gr := range g.groupsOf(app) {
		out.CertificateGroupIDs = append(out.CertificateGroupIDs, g.node(gr.node))
	}
	return out.Pack(), ua.StatusOK
}

// validIssuedLocked returns the certificates of a group of the application
// that are not revoked.
func (g *GDS) validIssuedLocked(app *Application, gr *group) []*IssuedCertificate {
	var out []*IssuedCertificate
	for _, ic := range app.Certificates {
		if ic.Revoked || ic.CertificateGroup != gr.key {
			continue
		}
		cert, err := uapolicy.ParseCertificate(ic.Certificate)
		if err != nil {
			continue
		}
		if slices.ContainsFunc(g.caNamesLocked(), func(n string) bool { return g.cas[n].issues(cert) && !g.cas[n].isRevoked(cert) }) {
			out = append(out, ic)
		}
	}
	return out
}

// getCertificates is GetCertificates (OPC 10000-12 §7.9.8): the
// certificates of the group the GDS issued to the application and did not
// revoke. "If null, the CertificateManager shall return the Certificates for
// all CertificateGroups assigned to the application", and "This list only
// includes Certificates that are currently valid".
func (g *GDS) getCertificates(ctx context.Context, c *caller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	var in gdsmethod.CertificateDirectoryTypeGetCertificatesInput
	if sc := methodargs.Unpack(ctx, gdsmethod.CertificateDirectoryTypeGetCertificates, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	g.lock()
	defer g.mu.Unlock()
	app, sc := g.authorizeAppLocked(c, g.guidOf(in.ApplicationID), g.isCAAdmin(c))
	if sc != ua.StatusOK {
		return nil, sc
	}
	groups := g.groupsOf(app)
	if !isNull(in.CertificateGroupID) {
		// "The CertificateGroupId is not recognized or not valid for the
		// application."
		gr := g.groupOf(in.CertificateGroupID)
		if !slices.Contains(groups, gr) {
			return nil, outOfRange(ctx, gdsmethod.CertificateDirectoryTypeGetCertificates, "CertificateGroupId")
		}
		groups = []*group{gr}
	}
	out := gdsmethod.CertificateDirectoryTypeGetCertificatesOutput{CertificateTypeIDs: []*ua.NodeID{}, Certificates: [][]byte{}}
	now := g.at
	for _, gr := range groups {
		for _, ic := range g.validIssuedLocked(app, gr) {
			if cert, err := uapolicy.ParseCertificate(ic.Certificate); err != nil || now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
				continue
			}
			out.CertificateTypeIDs = append(out.CertificateTypeIDs, ua.NewNumericNodeID(0, ic.CertificateType))
			out.Certificates = append(out.Certificates, slices.Clone(ic.Certificate))
		}
	}
	return out.Pack(), ua.StatusOK
}

// getTrustList is GetTrustList (OPC 10000-12 §7.9.9): the TrustList object
// of the group.
func (g *GDS) getTrustList(ctx context.Context, c *caller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	var in gdsmethod.CertificateDirectoryTypeGetTrustListInput
	if sc := methodargs.Unpack(ctx, gdsmethod.CertificateDirectoryTypeGetTrustList, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	g.lock()
	defer g.mu.Unlock()
	if _, sc := g.authorizeAppLocked(c, g.guidOf(in.ApplicationID), g.isCAAdmin(c)); sc != ua.StatusOK {
		return nil, sc
	}
	gr := g.groupOf(in.CertificateGroupID)
	if gr == nil {
		return nil, outOfRange(ctx, gdsmethod.CertificateDirectoryTypeGetTrustList, "CertificateGroupId")
	}
	out := gdsmethod.CertificateDirectoryTypeGetTrustListOutput{TrustListID: g.node(gr.trustNode)}
	return out.Pack(), ua.StatusOK
}

// getCertificateStatus is GetCertificateStatus (OPC 10000-12 §7.9.10): true
// when the application should ask for a new certificate of the type (of
// any type of the group for a null type): it has none, or the one it has
// passed two thirds of its validity or is of a CA the GDS no longer uses.
func (g *GDS) getCertificateStatus(ctx context.Context, c *caller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	var in gdsmethod.CertificateDirectoryTypeGetCertificateStatusInput
	if sc := methodargs.Unpack(ctx, gdsmethod.CertificateDirectoryTypeGetCertificateStatus, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	typ := in.CertificateTypeID
	g.lock()
	defer g.mu.Unlock()
	app, sc := g.authorizeAppLocked(c, g.guidOf(in.ApplicationID), g.isCAAdmin(c))
	if sc != ua.StatusOK {
		return nil, sc
	}
	gr := g.groupOf(in.CertificateGroupID)
	if gr == nil {
		return nil, outOfRange(ctx, gdsmethod.CertificateDirectoryTypeGetCertificateStatus, "CertificateGroupId")
	}
	types := gr.types
	if !isNull(typ) {
		ct, sc := g.certType(ctx, gdsmethod.CertificateDirectoryTypeGetCertificateStatus, gr, typ)
		if sc != ua.StatusOK {
			return nil, sc
		}
		types = []uint32{ct.id}
	}
	valid := g.validIssuedLocked(app, gr)
	now := g.at
	update := false
	for _, t := range types {
		fresh := false
		for _, ic := range valid {
			if ic.CertificateType != t {
				continue
			}
			cert, _ := uapolicy.ParseCertificate(ic.Certificate)
			renewAt := cert.NotBefore.Add(cert.NotAfter.Sub(cert.NotBefore) * 2 / 3)
			if ca := g.cas[certTypes[t].issuerFor(cert.PublicKey)]; now.Before(renewAt) && ca != nil && ca.issues(cert) {
				fresh = true
			}
		}
		if !fresh {
			update = true
		}
	}
	out := gdsmethod.CertificateDirectoryTypeGetCertificateStatusOutput{UpdateRequired: update}
	return out.Pack(), ua.StatusOK
}

// checkRevocationStatus is CheckRevocationStatus (OPC 10000-12 §7.9.11): any
// client over a signed channel. The status is that of the certificate with
// the CAs of the GDS; ValidityTime is when the answer has to be checked
// again (the NextUpdate of the CRL).
func (g *GDS) checkRevocationStatus(ctx context.Context, c *caller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	if sc := c.channelCheck(false); sc != ua.StatusOK {
		return nil, sc
	}
	var in gdsmethod.CertificateDirectoryTypeCheckRevocationStatusInput
	if sc := methodargs.Unpack(ctx, gdsmethod.CertificateDirectoryTypeCheckRevocationStatus, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	out := func(sc ua.StatusCode, t time.Time) []*ua.Variant {
		o := gdsmethod.CertificateDirectoryTypeCheckRevocationStatusOutput{CertificateStatus: sc, ValidityTime: t}
		return o.Pack()
	}
	cert, err := uapolicy.ParseCertificate(in.Certificate)
	if err != nil {
		return out(ua.StatusBadCertificateInvalid, time.Time{}), ua.StatusOK
	}
	g.lock()
	defer g.mu.Unlock()
	g.refreshCRLsLocked(ctx)
	for _, name := range g.caNamesLocked() {
		ca := g.cas[name]
		if !ca.issues(cert) {
			continue
		}
		next := time.Time{}
		if ca.crl != nil {
			next = ca.crl.NextUpdate.UTC()
		}
		switch now := g.at; {
		case ca.isRevoked(cert):
			return out(ua.StatusBadCertificateRevoked, next), ua.StatusOK
		case now.Before(cert.NotBefore) || now.After(cert.NotAfter):
			return out(ua.StatusBadCertificateTimeInvalid, next), ua.StatusOK
		}
		return out(ua.StatusOK, next), ua.StatusOK
	}
	return out(ua.StatusBadCertificateUntrusted, time.Time{}), ua.StatusOK
}

// PendingRequest is a certificate request that waits for approval.
type PendingRequest struct {
	// ID is the GUID of the RequestId.
	ID string
	// ApplicationURI is the URI of the application that made it.
	ApplicationURI   string
	CertificateGroup *ua.NodeID
	CertificateType  *ua.NodeID
	State            RequestState
	Created          time.Time
	// NewKeyPair tells a StartNewKeyPairRequest from a
	// StartSigningRequest.
	NewKeyPair bool
	// DomainNames are the host names and IP addresses the certificate
	// gets (Request.DomainNames).
	DomainNames []string
	// SubjectName is the subject of the certificate: the one
	// StartNewKeyPairRequest names, or that of the CertificateRequest
	// (RFC 2253); empty when the request has none, and the certificate gets the
	// first name the application had when the request was made. The GDS does
	// not compare it with the record of the application: whoever approves the
	// request does.
	SubjectName string
	// CertificateRequest is the PKCS #10 request (DER) of a
	// StartSigningRequest.
	CertificateRequest []byte
	// Approval tells how an approved request was approved (Request.Approval).
	Approval Approval
}

// Requests returns the open certificate requests, oldest first.
func (g *GDS) Requests() []*PendingRequest {
	g.lock()
	defer g.mu.Unlock()
	out := make([]*PendingRequest, 0, len(g.reqs))
	for _, r := range g.reqs {
		p := &PendingRequest{
			ID:               r.ID,
			CertificateGroup: g.node(g.groupByKey(r.CertificateGroup).node),
			CertificateType:  ua.NewNumericNodeID(0, r.CertificateType),
			State:            r.State,
			Created:          r.Created,
			NewKeyPair:       len(r.CertificateRequest) == 0,
			DomainNames:      slices.Clone(r.DomainNames),
			SubjectName:      r.SubjectName,

			CertificateRequest: slices.Clone(r.CertificateRequest),
			Approval:           r.Approval,
		}
		if !p.NewKeyPair {
			if csr, err := parseCSR(r.CertificateRequest); err == nil {
				p.SubjectName = csr.Subject.String()
			}
		}
		if a := g.apps[r.ApplicationID]; a != nil {
			p.ApplicationURI = a.Record.ApplicationURI
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b *PendingRequest) int {
		if c := a.Created.Compare(b.Created); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// ErrClosed is the error of ApproveRequest after Close.
var ErrClosed = errors.New("gdsserver: the GDS is closed")

// ErrUnknownRequest is the error of ApproveRequest for a request the GDS
// does not have.
var ErrUnknownRequest = errors.New("gdsserver: unknown certificate request")

// ApproveRequest approves (approve true) or rejects a pending certificate
// request by its ID (the GUID of the RequestId). The CertificateAuthority
// of an application decides with it about every request that
// Config.AutoApprove does not approve. A certificate issued for a request it
// approved authorizes Config.AutoApprove to approve its renewals
// (ApprovalAdministrator).
func (g *GDS) ApproveRequest(ctx context.Context, requestID string, approve bool) error {
	switch sc := g.lockChange(ctx); sc {
	case ua.StatusOK:
	case ua.StatusBadTimeout:
		return ctx.Err()
	default:
		return ErrStoreBusy
	}
	defer g.unlockChange()
	if g.closed {
		return ErrClosed
	}
	r := g.reqs[strings.ToLower(requestID)]
	if r == nil {
		return ErrUnknownRequest
	}
	if r.State != RequestPending {
		return fmt.Errorf("gdsserver: request %s is %s", r.ID, r.State)
	}
	r = cloneRequest(r)
	r.State = RequestRejected
	if approve {
		r.State, r.Approval = RequestApproved, ApprovalAdministrator
		if app := g.apps[r.ApplicationID]; app != nil && r.ApplicationURI == "" {
			// Of an earlier version: what is approved is the record as it is
			// now, which GDS.Requests showed.
			r.ApplicationURI, r.ApplicationName = app.Record.ApplicationURI, firstName(app.Record)
		}
	}
	if err := g.unlocked(ctx, func(ctx context.Context) error { return g.store.PutRequest(ctx, r) }); err != nil {
		return err
	}
	g.reqs[r.ID] = r
	return nil
}

// RequestID returns the GUID of a RequestId or ApplicationId NodeId of
// the GDS, "" for any other NodeId.
func (g *GDS) RequestID(n *ua.NodeID) string { return g.guidOf(n) }
