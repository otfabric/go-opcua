// SPDX-License-Identifier: MIT

// Package gdsserver makes a server.Server a Global Discovery Server (GDS)
// by the pull model of OPC UA Part 12 (v1.05): the Directory object with
// the application directory (§6: RegisterApplication, UpdateApplication,
// UnregisterApplication, FindApplications, GetApplication,
// QueryApplications, QueryServers) and certificate management (§7.9:
// StartSigningRequest, StartNewKeyPairRequest, FinishRequest,
// RevokeCertificate, GetCertificateGroups, GetCertificates, GetTrustList,
// GetCertificateStatus, CheckRevocationStatus) with the TrustLists of its
// certificate groups.
//
// Attach imports the GDS information model (namespace
// http://opcfoundation.org/UA/GDS/, node ids of package gdsid) into a
// server before it starts. The GDS signs certificates with its own
// certificate authorities, one per key type (RSA, NIST P-256, NIST P-384,
// brainpoolP256r1, brainpoolP384r1, Ed25519, Ed448), issues their CRLs and
// publishes them in the trust lists. The CAs are generated on first use or
// configured with Config.Issuers. The state lives in a Store: MemoryStore
// by default, or NewFileStore for a directory (one JSON file per record,
// written atomically, private files). The Store is called without a lock
// of the GDS or of the requests of the server: the state is read while a
// change writes it (a new CRL or revocation is seen then, and taken back
// when the write fails), and another change waits for it at most
// Config.StoreWait, then fails with Bad_ServerTooBusy (ErrStoreBusy). The
// application with the certificate is the commit of FinishRequest: a
// deletion of the completed request that fails is made again later
// (IssuedCertificate.RequestID), also after a restart while the
// application still has the certificate; otherwise the request ends with
// Config.RequestLifetime.
//
// # Certificate groups
//
//   - DefaultApplicationGroup: the application certificate types of
//     Config.CertificateTypes; its trust list holds every CA of the GDS.
//   - DefaultHttpsGroup: HttpsCertificateType (TLS server certificates,
//     RSA or ECDSA on P-256 or P-384) when the GDS has an RSA, NistP256 or
//     NistP384 CA; its trust list holds those CAs. A request for it may
//     leave out the ApplicationUri.
//   - DefaultUserTokenGroup: issues no certificates; its trust list holds
//     what a CertificateAuthorityAdmin adds (the issuers of the X.509 user
//     tokens a server accepts).
//
// GetCertificateGroups returns the application group for a client and all
// three (the HTTPS group only if it issues) for a server.
//
// # Authorization
//
// Part 12 §6.2 and §7.2 define who may call what, which the GDS enforces:
//
//   - RegisterApplication needs the DiscoveryAdmin role.
//   - UpdateApplication and UnregisterApplication need DiscoveryAdmin or
//     the application itself.
//   - GetApplication needs an authenticated user, an administrator or the
//     application itself.
//   - FindApplications, QueryApplications and QueryServers are open to
//     every session.
//   - StartSigningRequest, StartNewKeyPairRequest and FinishRequest need
//     the CertificateAuthorityAdmin role or the application itself over an
//     encrypted channel. FinishRequest also needs the application
//     certificate of the channel that made the request (§7.9.5, see
//     Certificate requests).
//   - RevokeCertificate needs CertificateAuthorityAdmin.
//   - GetCertificateGroups, GetCertificates, GetTrustList and
//     GetCertificateStatus need CertificateAuthorityAdmin or the
//     application itself.
//   - CheckRevocationStatus is open to every session on a signed channel.
//   - The TrustLists may be read by CertificateAuthorityAdmin,
//     SecurityAdmin and the registered applications, and changed by
//     CertificateAuthorityAdmin over an encrypted channel.
//
// Every method except FindApplications, GetApplication, QueryApplications
// and QueryServers needs a signed channel. The roles DiscoveryAdmin and
// CertificateAuthorityAdmin are nodes of the GDS namespace
// (GDS.DiscoveryAdminRole, GDS.CertificateAuthorityAdminRole); a
// server.WithRoleMapper gives them to sessions.
//
// The methods carry the RolePermissions of the GDS NodeSet, which the server
// and the GDS honour besides the rules above: a session none of whose roles has
// the Call permission is refused, except for the methods an application calls
// for itself (ApplicationSelfAdmin is a privilege, not a role, OPC 10000-12
// §7.2; server.SetCallPrivilege). A server.RBACAccessController applies the
// same RolePermissions and has no notion of the application itself: with it,
// an application without a role cannot call those methods for itself.
//
// "The application itself" is a session whose channel certificate carries
// the ApplicationUri of the record and is a certificate the GDS issued to
// the application and did not revoke. An application that has no such
// certificate yet, typically one with a self-signed certificate that asks
// for its first one, is accepted only when Config.SelfAdmin says so;
// otherwise a CertificateAuthorityAdmin requests the first certificate for
// it. Config.SelfAdmin decides only about certificates the GDS did not
// issue: one the GDS issued to the application and revoked, or one a CA of
// the GDS revoked, never manages the application.
//
// # Client applications of the server
//
// The server that hosts the GDS validates the application certificates of
// its clients as any server does: without a trust list it trusts none (OPC
// 10000-4 §6.1.3), and its SecureChannels with them fail. Give it the CAs
// of the GDS with their revocation lists (GDS.TrustList), so that the
// applications it issued certificates to are trusted, and the certificates
// of the applications an administrator approved, such as the self-signed
// certificate of an application that asks for its first one, with
// server.Server.SetClientTrustList after Attach. An application whose
// certificate is not approved enrolls through an administrator instead,
// who connects with an application the server trusts. Give the server the
// list again after a revocation and before the revocation lists reach their
// NextUpdate.
//
// # Certificate requests
//
// A request waits for approval (GDS.Requests, GDS.ApproveRequest);
// FinishRequest returns Bad_NothingToDo while it waits and issues the
// certificate once it is approved. FinishRequest is bound to the client that
// made the request: "the Client Certificate shall be the same as the one used
// to call StartSigningRequest or StartNewKeyPairRequest" (Part 12 §7.9.5). The
// request records the SHA-256 digest of the application certificate of its
// SecureChannel (Request.ClientCertificateHash); FinishRequest over another
// certificate, or over none, is refused with Bad_UserAccessDenied and changes
// nothing, and the same certificate finishes the request on any Session. A
// request stored by an earlier version records none and is refused. A session
// without a certificate of its channel (opc.https) makes no request:
// Bad_UserAccessDenied. Config.AutoApprove approves renewals at
// once: a request whose certificate carries nothing (ApplicationUri, subject,
// host names, IP addresses) that a certificate of the application of the same
// group and type does not, one that the GDS issued with an approval
// (IssuedCertificate.Approval) and that is neither revoked nor expired. Every
// other request waits, the first request of an application too: the
// DiscoveryUrls that an application may change itself (Part 12 §6.5.7) are
// no authorization for a certificate. What the certificate gets of the record
// is fixed when the request is made, and FinishRequest issues that. A signing request
// must carry the ApplicationUri of the application and a key of the
// certificate type, of any key type (uapolicy parses and checks the
// request); the issued certificate gets the host names of the discovery
// URLs as they are when the request is made (Request.DomainNames, shown by
// GDS.Requests): a later UpdateApplication does not change them, and a
// wildcard host is refused with Bad_InvalidArgument. The private key of StartNewKeyPairRequest is returned as PEM
// (PKCS #8, encrypted with PBES2 when a password is given) or PFX (PKCS #12
// with the certificate and its issuer, protected with the password).
//
// # Audit events
//
// When the server audits (server.WithAuditing), the methods report the
// audit events of the GDS NodeSet to the Server object and the Directory:
// ApplicationRegistrationChangedAuditEventType (Register, Update,
// Unregister), CertificateRequestedAuditEventType (StartSigningRequest,
// StartNewKeyPairRequest), CertificateDeliveredAuditEventType
// (FinishRequest, except while the request waits) and
// CertificateRevokedAuditEventType, with the arguments but without the
// password and the private key. The
// sessions that the RolePermissions of the event types give ReceiveEvents get
// them: SecurityAdmin, by the NodeSet.
package gdsserver
