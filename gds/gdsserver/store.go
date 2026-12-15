// SPDX-License-Identifier: MIT

package gdsserver

import (
	"context"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/ua"
)

// Store persists the state of a GDS: the application directory, the
// certificate requests, the certificate authorities and the trust list.
//
// The GDS reads the whole state when it is attached to a server and keeps
// it in memory; it then writes every change through to the Store before
// the change takes effect. A failing write fails the method call with
// Bad_InternalError and leaves the state as it was. Only one GDS may use a
// Store at a time.
//
// A Store holds secrets: the private keys of the certificate authorities
// (Issuer.PrivateKey) and the passwords of pending new key pair requests
// (Request.PrivateKeyPassword). A persistent implementation must protect
// them.
//
// The values passed to a Store and returned by it are not shared with the
// GDS afterwards: an implementation may keep them as they are, and must
// not change them.
//
// A Store keeps every field, those added in later versions too:
// Request.Approval and IssuedCertificate.Approval are what Config.AutoApprove
// decides with. One that loses them makes the GDS hold the requests for
// GDS.ApproveRequest; it never approves more. One that loses
// Request.ClientCertificateHash makes FinishRequest refuse the request.
type Store interface {
	// Load returns the complete state, the zero State for a new store.
	Load(ctx context.Context) (*State, error)

	// PutApplication inserts or replaces the application with its ID.
	PutApplication(ctx context.Context, app *Application) error
	// DeleteApplication removes the application with the ID.
	DeleteApplication(ctx context.Context, id string) error

	// PutRequest inserts or replaces the request with its ID.
	PutRequest(ctx context.Context, req *Request) error
	// DeleteRequest removes the request with the ID.
	DeleteRequest(ctx context.Context, id string) error

	// PutIssuer inserts or replaces the certificate authority with its
	// Name.
	PutIssuer(ctx context.Context, iss *Issuer) error

	// PutMeta replaces the counters and the trust list additions.
	PutMeta(ctx context.Context, meta *Meta) error
}

// State is everything a Store holds.
type State struct {
	Applications []*Application
	Requests     []*Request
	Issuers      []*Issuer
	Meta         *Meta // nil for a new store
}

// Application is an application of the directory.
type Application struct {
	// ID identifies the application: the GUID of its ApplicationId
	// NodeId.
	ID string
	// RecordID is the record identifier QueryApplications pages with.
	RecordID uint32
	// Record is the registered ApplicationRecordDataType (ApplicationID
	// nil).
	Record *gds.ApplicationRecord
	// EndpointIDs are the record identifiers of QueryServers, one for each
	// of Record.DiscoveryURLs.
	EndpointIDs []uint32
	// Certificates are the certificates the GDS issued to the application.
	Certificates []*IssuedCertificate
}

// IssuedCertificate is a certificate the GDS issued.
type IssuedCertificate struct {
	// CertificateType is the numeric id of the certificate type in
	// namespace 0, for example id.EccNistP256ApplicationCertificateType.
	CertificateType uint32
	// Certificate is the certificate (DER).
	Certificate []byte
	// Revoked tells that RevokeCertificate or UnregisterApplication
	// revoked it.
	Revoked bool
	// CertificateGroup is the group it was issued for: GroupApplication,
	// GroupHTTPS or GroupUserToken.
	CertificateGroup string
	// Approval is that of the request it was issued for. ApprovalNone, as
	// for a certificate an earlier version issued, which did not record it,
	// authorizes no request of Config.AutoApprove.
	Approval Approval
	// RequestID is the RequestId of the request it was issued for (empty
	// for one an earlier version issued). A request whose application has
	// it is completed: the GDS deletes it from the Store again when that
	// failed after the application was stored.
	RequestID string `json:",omitempty"`
}

// Approval tells how a certificate request was approved, and so whether the
// certificate issued for it authorizes Config.AutoApprove to approve later
// requests of the application for what the certificate carries.
type Approval string

// The approvals of a request.
const (
	// ApprovalNone: not approved, or approved by an earlier version of the
	// GDS that did not record how. It authorizes nothing.
	ApprovalNone Approval = ""
	// ApprovalAdministrator: GDS.ApproveRequest approved it.
	ApprovalAdministrator Approval = "Administrator"
	// ApprovalRenewal: Config.AutoApprove approved it, because a certificate
	// of the application that was issued with an approval that authorizes
	// carries everything its certificate gets.
	ApprovalRenewal Approval = "Renewal"
)

// authorizes reports an approval that authorizes Config.AutoApprove.
func (a Approval) authorizes() bool { return a == ApprovalAdministrator || a == ApprovalRenewal }

// The certificate groups of the Directory, as Request.CertificateGroup and
// IssuedCertificate.CertificateGroup name them.
const (
	GroupApplication = ""          // DefaultApplicationGroup
	GroupHTTPS       = "https"     // DefaultHttpsGroup
	GroupUserToken   = "usertoken" // DefaultUserTokenGroup
)

// RequestState is the state of a certificate request.
type RequestState int

// The states of a certificate request (Part 12 §7.9.5): a new request
// waits for the approval of a CertificateAuthorityAdmin (or is approved at
// once with Config.AutoApprove, within what it authorizes); FinishRequest
// issues the certificate of an approved request and removes the request.
const (
	RequestPending RequestState = iota
	RequestApproved
	RequestRejected
)

func (s RequestState) String() string {
	switch s {
	case RequestPending:
		return "Pending"
	case RequestApproved:
		return "Approved"
	case RequestRejected:
		return "Rejected"
	}
	return "Unknown"
}

// Request is a certificate request of StartSigningRequest or
// StartNewKeyPairRequest.
type Request struct {
	// ID identifies the request: the GUID of its RequestId NodeId.
	ID string
	// ApplicationID is the ID of the application that made it.
	ApplicationID string
	// CertificateType is the numeric id of the certificate type in
	// namespace 0.
	CertificateType uint32
	// CertificateGroup is the group of the request (GroupApplication,
	// GroupHTTPS).
	CertificateGroup string
	State            RequestState
	Created          time.Time

	// CertificateRequest is the PKCS #10 request of StartSigningRequest.
	CertificateRequest []byte

	// The arguments of StartNewKeyPairRequest; PrivateKeyFormat is
	// gds.PrivateKeyFormatPEM or gds.PrivateKeyFormatPFX.
	//
	// DomainNames are the host names and IP addresses the certificate gets,
	// fixed when the request is made: those StartNewKeyPairRequest names,
	// otherwise the hosts of the application's DiscoveryUrls at that time.
	// A later change of the DiscoveryUrls does not change them, so what an
	// administrator approves is what is issued.
	SubjectName        string
	DomainNames        []string
	PrivateKeyFormat   string
	PrivateKeyPassword string

	// ApplicationURI is the ApplicationUri the certificate gets and
	// ApplicationName the first name of the application, its common name
	// when the request names no subject: those of the record when the
	// request is made, as DomainNames. A request stored by an earlier
	// version has neither and gets those of the record when GDS.ApproveRequest
	// approves it.
	ApplicationURI  string
	ApplicationName string

	// Approval tells how the request was approved (State RequestApproved).
	// A request that an earlier version approved has none and waits for
	// GDS.ApproveRequest again.
	Approval Approval

	// ClientCertificateHash is the SHA-256 digest of the DER encoding of the
	// application instance certificate of the SecureChannel that made the
	// request. FinishRequest must be called with the same certificate ("the
	// Client Certificate shall be the same as the one used to call
	// StartSigningRequest or StartNewKeyPairRequest", OPC 10000-12 §7.9.5).
	// A request stored by an earlier version has none, and FinishRequest
	// refuses it with Bad_UserAccessDenied.
	ClientCertificateHash []byte
}

// Issuer is a certificate authority of the GDS.
type Issuer struct {
	// Name is the key type of the CA: "RSA", "NistP256", "NistP384",
	// "BrainpoolP256r1", "BrainpoolP384r1", "Curve25519" or "Curve448". The
	// record of a CA that Config.Issuers replaced by one with another key has a
	// name of its own ("RSA-retired-" and the key, 32 hexadecimal digits), and
	// no PrivateKey.
	Name string
	// Certificate is the CA certificate (DER).
	Certificate []byte
	// PrivateKey is the key of the CA (PKCS #8, DER).
	PrivateKey []byte
	// CRL is the current certificate revocation list (DER).
	CRL []byte
	// CRLNumber is the number of the current CRL.
	CRLNumber uint64
	// Revoked are the certificates the CA revoked that its CRL lists.
	Revoked []*RevokedCertificate
	// History are the revoked certificates that the CRL lists no longer. They
	// stay revoked; Config.RevocationRetention tells how long they are kept.
	History []*RevokedCertificate
	// ScheduledCRL is when the last regularly scheduled CRL was signed (the
	// first CRL of a CA starts the schedule). The CRL that a revocation makes
	// is not one.
	ScheduledCRL time.Time
}

// RevokedCertificate is an entry of a CRL.
type RevokedCertificate struct {
	// SerialNumber is the serial number (big-endian, unsigned).
	SerialNumber []byte
	RevokedAt    time.Time
	// NotAfter is when the certificate expires, zero if it is not known: the
	// CRLs always list it then.
	NotAfter time.Time
	// Listed tells that a regularly scheduled CRL that was signed after
	// NotAfter listed it: the next CRL does not (RFC 5280 §3.3).
	Listed bool
}

// Meta holds the counters of the directory and the certificates and CRLs
// a CertificateAuthorityAdmin added to the trust list.
type Meta struct {
	// NextRecordID is the next record identifier for QueryApplications
	// and QueryServers.
	NextRecordID uint32
	// CounterResetTime is when the record identifiers started.
	CounterResetTime time.Time
	// TrustList holds the entries of the trust list of the
	// DefaultApplicationGroup besides the CA certificates and CRLs of the
	// GDS.
	TrustList *ua.TrustListDataType
	// GroupTrustLists holds those of the other groups by GroupHTTPS and
	// GroupUserToken.
	GroupTrustLists map[string]*ua.TrustListDataType
}

// MemoryStore is a Store that keeps the state in memory: it lives as long
// as the process and survives a restart of the GDS (a new server with the
// same MemoryStore).
type MemoryStore struct {
	mu    sync.Mutex
	apps  map[string]*Application
	reqs  map[string]*Request
	iss   map[string]*Issuer
	meta  *Meta
	fails func(op string) error
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{apps: map[string]*Application{}, reqs: map[string]*Request{}, iss: map[string]*Issuer{}}
}

// failWith makes the writes fail with what f returns for the operation
// ("PutApplication", ...), for tests.
func (m *MemoryStore) failWith(f func(op string) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fails = f
}

func (m *MemoryStore) fail(op string) error {
	if m.fails == nil {
		return nil
	}
	return m.fails(op)
}

// Load returns a copy of the state.
func (m *MemoryStore) Load(context.Context) (*State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.fail("Load"); err != nil {
		return nil, err
	}
	st := &State{}
	for _, a := range m.apps {
		st.Applications = append(st.Applications, cloneApplication(a))
	}
	sort.Slice(st.Applications, func(i, j int) bool { return st.Applications[i].RecordID < st.Applications[j].RecordID })
	for _, r := range m.reqs {
		st.Requests = append(st.Requests, cloneRequest(r))
	}
	sort.Slice(st.Requests, func(i, j int) bool { return st.Requests[i].ID < st.Requests[j].ID })
	for _, i := range m.iss {
		st.Issuers = append(st.Issuers, cloneIssuer(i))
	}
	sort.Slice(st.Issuers, func(i, j int) bool { return st.Issuers[i].Name < st.Issuers[j].Name })
	if m.meta != nil {
		st.Meta = cloneMeta(m.meta)
	}
	return st, nil
}

// PutApplication stores a copy of app.
func (m *MemoryStore) PutApplication(_ context.Context, app *Application) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.fail("PutApplication"); err != nil {
		return err
	}
	m.apps[app.ID] = cloneApplication(app)
	return nil
}

// DeleteApplication removes an application.
func (m *MemoryStore) DeleteApplication(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.fail("DeleteApplication"); err != nil {
		return err
	}
	delete(m.apps, id)
	return nil
}

// PutRequest stores a copy of req.
func (m *MemoryStore) PutRequest(_ context.Context, req *Request) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.fail("PutRequest"); err != nil {
		return err
	}
	m.reqs[req.ID] = cloneRequest(req)
	return nil
}

// DeleteRequest removes a request.
func (m *MemoryStore) DeleteRequest(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.fail("DeleteRequest"); err != nil {
		return err
	}
	delete(m.reqs, id)
	return nil
}

// PutIssuer stores a copy of iss.
func (m *MemoryStore) PutIssuer(_ context.Context, iss *Issuer) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.fail("PutIssuer"); err != nil {
		return err
	}
	m.iss[iss.Name] = cloneIssuer(iss)
	return nil
}

// PutMeta stores a copy of meta.
func (m *MemoryStore) PutMeta(_ context.Context, meta *Meta) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.fail("PutMeta"); err != nil {
		return err
	}
	m.meta = cloneMeta(meta)
	return nil
}

func cloneRecord(r *gds.ApplicationRecord) *gds.ApplicationRecord {
	if r == nil {
		return nil
	}
	out := *r
	out.ApplicationNames = make([]*ua.LocalizedText, len(r.ApplicationNames))
	for i, n := range r.ApplicationNames {
		if n != nil {
			c := *n
			out.ApplicationNames[i] = &c
		}
	}
	out.DiscoveryURLs = slices.Clone(r.DiscoveryURLs)
	out.ServerCapabilities = slices.Clone(r.ServerCapabilities)
	return &out
}

func cloneApplication(a *Application) *Application {
	out := *a
	out.Record = cloneRecord(a.Record)
	out.EndpointIDs = slices.Clone(a.EndpointIDs)
	out.Certificates = make([]*IssuedCertificate, len(a.Certificates))
	for i, c := range a.Certificates {
		x := *c
		x.Certificate = slices.Clone(c.Certificate)
		out.Certificates[i] = &x
	}
	return &out
}

func cloneRequest(r *Request) *Request {
	out := *r
	out.CertificateRequest = slices.Clone(r.CertificateRequest)
	out.DomainNames = slices.Clone(r.DomainNames)
	out.ClientCertificateHash = slices.Clone(r.ClientCertificateHash)
	return &out
}

func cloneIssuer(i *Issuer) *Issuer {
	out := *i
	out.Certificate = slices.Clone(i.Certificate)
	out.PrivateKey = slices.Clone(i.PrivateKey)
	out.CRL = slices.Clone(i.CRL)
	out.Revoked = cloneRevoked(i.Revoked)
	out.History = cloneRevoked(i.History)
	return &out
}

func cloneRevoked(rs []*RevokedCertificate) []*RevokedCertificate {
	out := make([]*RevokedCertificate, len(rs))
	for k, r := range rs {
		x := *r
		x.SerialNumber = slices.Clone(r.SerialNumber)
		out[k] = &x
	}
	return out
}

func cloneTrustList(d *ua.TrustListDataType) *ua.TrustListDataType {
	if d == nil {
		return nil
	}
	cl := func(xs [][]byte) [][]byte {
		out := make([][]byte, len(xs))
		for i, x := range xs {
			out[i] = slices.Clone(x)
		}
		return out
	}
	return &ua.TrustListDataType{
		SpecifiedLists:      d.SpecifiedLists,
		TrustedCertificates: cl(d.TrustedCertificates),
		TrustedCrls:         cl(d.TrustedCrls),
		IssuerCertificates:  cl(d.IssuerCertificates),
		IssuerCrls:          cl(d.IssuerCrls),
	}
}

func cloneMeta(m *Meta) *Meta {
	out := *m
	out.TrustList = cloneTrustList(m.TrustList)
	if m.GroupTrustLists != nil {
		out.GroupTrustLists = make(map[string]*ua.TrustListDataType, len(m.GroupTrustLists))
		for k, v := range m.GroupTrustLists {
			out.GroupTrustLists[k] = cloneTrustList(v)
		}
	}
	return &out
}
