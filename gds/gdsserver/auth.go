// SPDX-License-Identifier: MIT

package gdsserver

import (
	"bytes"
	"context"
	"crypto/x509"
	"reflect"
	"slices"

	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// caller is the session that calls a method of the GDS.
type caller struct {
	mc *server.MethodCaller
	// encrypted: the channel is encrypted (Part 12 §7.9.3).
	encrypted bool
	// cert is the application instance certificate of the channel, nil
	// on a channel without security.
	cert *x509.Certificate
	// auditGroup and auditType are the certificate group and type of a
	// certificate request, for its audit event.
	auditGroup, auditType *ua.NodeID
}

func newCaller(ctx context.Context, mc *server.MethodCaller) *caller {
	return &caller{mc: mc, encrypted: channelsec.Encrypted(ctx, mc.SecurityMode)}
}

// identify returns the caller of a method: a session is required.
func (g *GDS) identify(ctx context.Context) (*caller, ua.StatusCode) {
	mc, ok := server.MethodCallerFromContext(ctx)
	if !ok || mc.SessionID == nil {
		return nil, ua.StatusBadUserAccessDenied
	}
	c := newCaller(ctx, mc)
	if len(mc.ClientCertificate) > 0 {
		if certs, err := uapolicy.ParseCertificates(mc.ClientCertificate); err == nil && len(certs) > 0 {
			c.cert = certs[0]
		}
	}
	return c, ua.StatusOK
}

// hasRole reports whether the session has the role.
func (c *caller) hasRole(role *ua.NodeID) bool {
	return slices.ContainsFunc(c.mc.Roles, func(r *ua.NodeID) bool { return r.Equal(role) })
}

// signed reports a channel that signs (Sign or SignAndEncrypt).
func (c *caller) signed() bool {
	return c.mc.SecurityMode == ua.MessageSecurityModeSign || c.mc.SecurityMode == ua.MessageSecurityModeSignAndEncrypt
}

// channelCheck returns Bad_SecurityModeInsufficient for a channel that does
// not sign, or does not encrypt when encrypt is set.
func (c *caller) channelCheck(encrypt bool) ua.StatusCode {
	if encrypt && !c.encrypted || !c.signed() {
		return ua.StatusBadSecurityModeInsufficient
	}
	return ua.StatusOK
}

// isDiscoveryAdmin, isCAAdmin report the roles of Part 12 §6.2 and §7.2.
func (g *GDS) isDiscoveryAdmin(c *caller) bool { return c.hasRole(g.DiscoveryAdminRole()) }
func (g *GDS) isCAAdmin(c *caller) bool        { return c.hasRole(g.CertificateAuthorityAdminRole()) }

// selfLocked returns the application app, as it is now, if the caller is
// that application, and nil if it is not (the
// ApplicationSelfAdmin privilege of Part 12 §6.2): its channel
// certificate carries the application URI of the record and is a
// certificate the GDS issued to the application and did not revoke, or one
// that the GDS did not issue and that Config.SelfAdmin accepts. A certificate
// the GDS issued to the application and revoked (or that a CA of the GDS
// revoked) is never one: Config.SelfAdmin is not asked about it.
func (g *GDS) selfLocked(c *caller, app *Application) *Application {
	if c.cert == nil || app == nil || !c.signed() || !isNormal(app.Record.ApplicationURI) {
		return nil
	}
	if !slices.Contains(certURIs(c.cert), app.Record.ApplicationURI) {
		return nil
	}
	if g.issuedLocked(app, c.cert) {
		return app
	}
	if g.revokedLocked(app, c.cert) {
		return nil
	}
	if f := g.cfg.SelfAdmin; f != nil {
		return g.askSelfAdminLocked(f, c, app)
	}
	return nil
}

// askSelfAdminLocked asks Config.SelfAdmin without mu (callback isolation
// §8: decide without locks, then revalidate): the caller holds mu, which is
// held again when it returns, also when f panics or ends the goroutine. The
// answer is about the record and the certificate it was asked with: it
// counts for the application as it is afterwards, which is returned, if that
// still has this record and the certificate was not revoked meanwhile.
// Another call that gave the application a certificate does not change the
// answer; anything else is a refusal.
func (g *GDS) askSelfAdminLocked(f func(*gds.ApplicationRecord, *x509.Certificate) bool, c *caller, app *Application) *Application {
	at := g.at
	ok := false
	func() {
		rec := cloneRecord(app.Record)
		g.mu.Unlock()
		defer func() {
			g.mu.Lock()
			g.at = at
		}()
		ok = f(rec, c.cert)
	}()
	now := g.apps[app.ID]
	if !ok || now == nil || g.revokedLocked(now, c.cert) || !reflect.DeepEqual(now.Record, app.Record) {
		return nil
	}
	return now
}

// revokedLocked reports whether cert is a certificate the GDS issued to the
// application and revoked, or one that a CA of the GDS revoked: issuedLocked
// refuses it, and Config.SelfAdmin, which decides about the certificates the
// GDS did not issue, is not asked about it.
func (g *GDS) revokedLocked(app *Application, cert *x509.Certificate) bool {
	if slices.ContainsFunc(app.Certificates, func(ic *IssuedCertificate) bool {
		return ic.Revoked && bytes.Equal(ic.Certificate, cert.Raw)
	}) {
		return true
	}
	for _, ca := range g.cas {
		if ca.issues(cert) && ca.isRevoked(cert) {
			return true
		}
	}
	return false
}

// issuedLocked reports whether cert is a certificate the GDS issued to the
// application and did not revoke, of a CA that still signs and did not
// revoke it.
func (g *GDS) issuedLocked(app *Application, cert *x509.Certificate) bool {
	for _, ic := range app.Certificates {
		if ic.Revoked || !bytes.Equal(ic.Certificate, cert.Raw) {
			continue
		}
		for _, ca := range g.cas {
			if ca.issues(cert) && !ca.isRevoked(cert) {
				return true
			}
		}
	}
	return false
}

// authorizeApp checks that the caller may act for the application with
// the ID: with the role, or as the application itself. It returns the
// application, nil and Bad_NotFound if there is none, or the status the
// call fails with. An unknown application is reported only to callers
// with the role.
func (g *GDS) authorizeAppLocked(c *caller, appID string, admin bool) (*Application, ua.StatusCode) {
	app := g.apps[appID]
	if admin {
		if app == nil {
			return nil, ua.StatusBadNotFound
		}
		return app, ua.StatusOK
	}
	if app != nil {
		app = g.selfLocked(c, app)
	}
	if app == nil {
		return nil, ua.StatusBadUserAccessDenied
	}
	return app, ua.StatusOK
}

// authorizeTrustList is the Authorize of the TrustList object: reading
// needs the CertificateAuthorityAdmin or SecurityAdmin role or a registered
// application with a certificate of the GDS; changing it the
// CertificateAuthorityAdmin role. The channel must sign; changes need an
// encrypted one.
func (g *GDS) authorizeTrustList(ctx context.Context, mc *server.MethodCaller, _ string, write bool) ua.StatusCode {
	c := newCaller(ctx, mc)
	if sc := c.channelCheck(write); sc != ua.StatusOK {
		return sc
	}
	if g.isCAAdmin(c) {
		return ua.StatusOK
	}
	if write {
		return ua.StatusBadUserAccessDenied
	}
	if c.hasRole(ua.RoleSecurityAdmin.NodeID()) {
		return ua.StatusOK
	}
	if !g.isSelf(mc) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

// isSelf reports whether the caller is a registered application that may
// manage itself.
func (g *GDS) isSelf(mc *server.MethodCaller) bool {
	c := &caller{mc: mc}
	if certs, err := uapolicy.ParseCertificates(mc.ClientCertificate); err == nil && len(certs) > 0 {
		c.cert = certs[0]
	}
	g.lock()
	defer g.mu.Unlock()
	for _, u := range certURIs(c.cert) {
		if app := g.apps[g.byURI[u]]; app != nil && g.selfLocked(c, app) != nil {
			return true
		}
	}
	return false
}

func certURIs(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}
	out := make([]string, 0, len(cert.URIs))
	for _, u := range cert.URIs {
		out = append(out, u.String())
	}
	return out
}
