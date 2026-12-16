// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/signercache"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/internal/trustlist"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// PushManagement configures certificate management by the push model of
// OPC UA Part 12 §7: a client with the SecurityAdmin role manages the trust
// lists and the certificates of the server through the ServerConfiguration
// object (Part 12 §7.10.3).
//
// The server has the three certificate groups of Part 12 §7.8.3:
//
//   - DefaultApplicationGroup: the application instance certificates and
//     the trust list the application certificates of the clients are
//     validated against, which replaces WithClientCertificateTrustList.
//   - DefaultHttpsGroup: the TLS certificate of the opc.https and opc.wss
//     endpoints and the trust list for the TLS client certificates of
//     HTTPSClientCertificates.
//   - DefaultUserTokenGroup: the trust list X.509 user identity tokens are
//     validated against, before a WithX509UserValidator is asked.
//
// The validation is that of [WithClientTrustList] for all of them: a
// certificate issued by a CA needs the current revocation list of each CA of
// its chain. A trust list that is pushed without one is accepted ("All
// suppressible errors shall be ignored", Part 12 §7.8.2.5) and takes effect
// with ApplyChanges, whoever it locks out: it has to come with the revocation
// lists, and to be pushed again before they expire.
type PushManagement struct {
	// TrustList is the trust list of the DefaultApplicationGroup the server
	// starts with (nil: an empty one, which rejects every client
	// certificate). It should hold the certificate, or the CA, of the
	// client that manages the server. SpecifiedLists is ignored: all four
	// lists are taken.
	TrustList *ua.TrustListDataType

	// HTTPSTrustList and UserTokenTrustList are the trust lists of the
	// DefaultHttpsGroup and the DefaultUserTokenGroup the server starts
	// with (nil: empty ones).
	HTTPSTrustList     *ua.TrustListDataType
	UserTokenTrustList *ua.TrustListDataType

	// HTTPSTrustListValidation and UserTokenTrustListValidation suppress
	// errors of the validation against the trust lists of the
	// DefaultHttpsGroup and the DefaultUserTokenGroup, as
	// WithTrustListValidation does for the DefaultApplicationGroup (Part 12
	// §7.8.2.10). Zero suppresses nothing: a certificate needs the current
	// revocation list of each CA of its chain.
	HTTPSTrustListValidation     ua.TrustListValidationOptions
	UserTokenTrustListValidation ua.TrustListValidationOptions

	// HTTPSClientCertificates selects what the opc.https and opc.wss
	// endpoints do with TLS client certificates. The default leaves the
	// TLS configuration alone.
	HTTPSClientCertificates HTTPSClientAuth

	// MaxTrustListSize is the most bytes an encoded trust list may have,
	// published as MaxTrustListSize. Zero selects 1 MiB.
	MaxTrustListSize uint32

	// MaxRejectedCertificates bounds the list GetRejectedList returns: the
	// most recently rejected certificates. Zero selects 64.
	MaxRejectedCertificates int

	// ApplyImmediately makes every change take effect when its method
	// returns, without ApplyChanges: CloseAndUpdate and UpdateCertificate
	// then return applyChangesRequired false. By default changes are
	// collected in a transaction of the calling session and take effect
	// with ApplyChanges (Part 12 §7.10.2).
	ApplyImmediately bool

	// Authorizer decides who may call the certificate management methods
	// (nil: sessions with the SecurityAdmin role, Part 12 §7.2). It is a
	// delegated decision: it replaces that check of the SecurityAdmin role
	// in the methods, and nothing else. It is asked only for the calls that
	// the native checks of the Call service allow: the RolePermissions of
	// the methods, which grant SecurityAdmin alone unless the application
	// sets others (namespace 0 gives them to the standard methods, the
	// server to GetCertificates, CreateSelfSignedCertificate and
	// DeleteCertificate, which it adds), the AccessRestrictions, the
	// AccessController and the Guards. Whatever it decides, the methods
	// are refused on channels that are not encrypted.
	Authorizer PushAuthorizer

	// LegacyMethodPermissions restores the access to GetCertificates,
	// CreateSelfSignedCertificate and DeleteCertificate before v1.50.0: the
	// server does not give them the RolePermissions of SecurityAdmin, so
	// where neither they nor namespace 0 have RolePermissions, the
	// RolePermissions do not restrict who may call them, and the Authorizer
	// (nil: the check of the SecurityAdmin role) decides. RolePermissions
	// the application configures still apply, and the methods are still
	// refused on channels that are not encrypted. New logs a warning. It
	// is a compatibility option: configure RolePermissions instead.
	LegacyMethodPermissions bool

	// Store, if set, persists what ApplyChanges and ResetToServerDefaults
	// apply. The server does not write files on its own: pushstore.OpenDir
	// (package server/pushstore) is a Store on a directory that writes
	// each ApplyChanges atomically and restores it at the next start. A
	// Store that implements CertificateBatchStore persists every change of
	// an ApplyChanges in one write; one that implements
	// CertificateGroupStore persists the changes of every certificate
	// group; otherwise only those of the DefaultApplicationGroup are
	// persisted. A CertificateLoadStore is loaded by New.
	Store CertificateStore

	// PFXPassword returns the password of a PKCS #12 (PFX) private key that
	// UpdateCertificate receives for the certificate group and type (Part
	// 12 §7.10.4 carries no password: it is a secret of the server). Nil
	// or an empty password reads PFX files without a password.
	PFXPassword func(ctx context.Context, certificateGroup, certificateType *ua.NodeID) (string, error)

	// TrustListUpdateFrequency is the UpdateFrequency of the trust lists
	// (Part 12 §7.8.2.1): how often they are expected to be updated. Zero
	// leaves it unset and the TrustListOutOfDate alarms inactive.
	TrustListUpdateFrequency time.Duration

	// Alarms, if set, adds the CertificateExpired and TrustListOutOfDate
	// alarms of the certificate groups (Part 12 §7.8.3).
	Alarms *CertificateAlarms

	// CertificateGroups are certificate groups of the application beyond
	// the three default ones (Part 12 §7.8.3: a CertificateGroupFolder may
	// hold more), for example a trust list for the certificates of a
	// third-party system or the client certificate of an outgoing
	// connection. Each is a CertificateGroupType object in the
	// CertificateGroups folder of ServerConfiguration with its own TrustList
	// and CertificateTypes, and takes part in the transactions,
	// GetCertificates, CreateSigningRequest, UpdateCertificate,
	// CreateSelfSignedCertificate, DeleteCertificate, ResetToServerDefaults
	// and the alarms like the default groups. The server does not use them
	// itself: the application reads them with Server.GroupCertificate and
	// validates against their trust lists with Server.VerifyGroupCertificate.
	CertificateGroups []CertificateGroup

	// OnReset, if set, is called in a goroutine of its own after a
	// ResetToServerDefaults. The server has the configuration it was started
	// with again and announces SHUTDOWN_4 ("after this Method completes the
	// Server shall set the ServerState to SHUTDOWN", Part 12 §7.10.13), with
	// ten seconds in SecondsTillShutdown for the client to receive the
	// response. It does not stop by itself: the application restarts it after
	// that time, or calls Server.SetServerState with RUNNING_0 when it goes
	// on without.
	OnReset func()
}

// CertificateGroup is a certificate group of the application (see
// PushManagement.CertificateGroups).
type CertificateGroup struct {
	// Name is the BrowseName of the group, unique and not one of the
	// default groups. Its NodeId is the String NodeId
	// "CertificateGroups.<Name>" in the namespace
	// CertificateAlarmsNamespaceURI (Server.CertificateGroupID).
	Name string

	// CertificateTypes are the types of the certificates of the group
	// (Part 12 §7.8.4): RsaMinApplicationCertificateType,
	// RsaSha256ApplicationCertificateType, the concrete ECC application
	// certificate types, HttpsCertificateType, UserCertificateType,
	// TLSServerCertificateType or TLSClientCertificateType. A group without
	// types has a trust list only, as the DefaultUserTokenGroup.
	CertificateTypes []*ua.NodeID

	// TrustList is the trust list the group starts with (nil: an empty
	// one). SpecifiedLists is ignored: all four lists are taken.
	TrustList *ua.TrustListDataType

	// TrustListValidation suppresses errors of the validation against the
	// trust list, see PushManagement.UserTokenTrustListValidation.
	TrustListValidation ua.TrustListValidationOptions

	// Certificates are the certificates the group starts with, at most one
	// per type.
	Certificates []GroupCertificate
}

// GroupCertificate is a certificate of a certificate group with its
// issuer chain and private key.
type GroupCertificate struct {
	// CertificateType is one of the CertificateTypes of the group.
	CertificateType *ua.NodeID
	// Certificate is the DER encoded certificate.
	Certificate []byte
	// Issuers are the DER encoded certificates of its issuer chain.
	Issuers [][]byte
	// PrivateKey is its key (an *rsa.PrivateKey for the RSA application
	// certificate types).
	PrivateKey crypto.Signer
}

// HTTPSClientAuth selects how the opc.https and opc.wss endpoints of a
// server with push management treat TLS client certificates.
type HTTPSClientAuth int

const (
	// HTTPSClientCertificatesIgnore leaves the TLS configuration (and its
	// ClientAuth) as it is: the trust list of the DefaultHttpsGroup is not
	// used.
	HTTPSClientCertificatesIgnore HTTPSClientAuth = iota
	// HTTPSClientCertificatesVerifyIfGiven requests a TLS client
	// certificate and, if the client presents one, validates it against
	// the trust list of the DefaultHttpsGroup.
	HTTPSClientCertificatesVerifyIfGiven
	// HTTPSClientCertificatesRequire requires a TLS client certificate
	// that the trust list of the DefaultHttpsGroup validates.
	HTTPSClientCertificatesRequire
)

// CertificateAlarms configures the alarms of the certificate groups (Part
// 12 §7.8.3): CertificateExpired (CertificateExpirationAlarmType, Part 12
// §7.8.5) of the DefaultApplicationGroup and the DefaultHttpsGroup, active
// from ExpirationLimit before the certificate of the group that expires
// first until it is replaced, and TrustListOutOfDate
// (TrustListOutOfDateAlarmType, Part 12 §7.8.6) of every group, active
// when the trust list has not been updated for TrustListUpdateFrequency.
//
// The alarms are Alarms & Conditions conditions (Server.AddCondition) with
// the source node of their certificate group, in the namespace
// CertificateAlarmsNamespaceURI. They report their events to the group
// and the Server object.
type CertificateAlarms struct {
	// ExpirationLimit is how long before the expiry the CertificateExpired
	// alarm becomes active (zero: two weeks, the default of Part 12).
	ExpirationLimit time.Duration
	// CheckInterval is how often the server evaluates the alarms (zero:
	// one minute). They are also evaluated whenever a certificate or a
	// trust list changes.
	CheckInterval time.Duration
}

// CertificateAlarmsNamespaceURI is the namespace of the nodes of the
// certificate alarms.
const CertificateAlarmsNamespaceURI = "urn:otfabric:go-opcua:certificates"

// PushAuthorizer decides whether the caller may call a certificate
// management method: the method name ("UpdateCertificate", "ApplyChanges",
// "OpenWithMasks", "AddCertificate", ...). It returns ua.StatusOK to allow
// the call, otherwise the Bad status the call fails with (typically
// ua.StatusBadUserAccessDenied); a status that is neither StatusOK nor Bad
// refuses with Bad_UserAccessDenied. It gets a copy of the caller.
type PushAuthorizer func(ctx context.Context, caller *MethodCaller, method string) ua.StatusCode

// CertificateStore persists the changes push certificate management makes,
// so that a restarted server can be configured with them. ApplyChanges
// calls it before the changes take effect; an error fails ApplyChanges with
// Bad_InternalError and discards its transaction, as any error ApplyChanges
// finds does ("If any errors are found then all changes are discarded",
// Part 12 §7.10.2), and nothing is applied.
//
// The methods of CertificateStore, CertificateGroupStore and
// CertificateDeleteStore store one trust list or certificate per call: an
// error part-way leaves the earlier ones stored. A store that implements
// CertificateBatchStore receives all the changes in one call instead, and a
// CertificateLoadStore is restored by New. Package server/pushstore
// implements all of them on a directory.
type CertificateStore interface {
	// StoreTrustList persists the trust list of the DefaultApplicationGroup.
	StoreTrustList(ctx context.Context, tl *ua.TrustListDataType) error
	// StoreCertificate persists a new application instance certificate of
	// the certificate type (for example
	// RsaSha256ApplicationCertificateType) and its key. Its issuers are in
	// the trust list (Part 12 §7.10.5): issuers is empty.
	StoreCertificate(ctx context.Context, certificateType *ua.NodeID, cert []byte, issuers [][]byte, key crypto.Signer) error
}

// CertificateGroupStore is a CertificateStore that persists the trust lists
// and certificates of every certificate group. The server calls these
// methods instead of those of CertificateStore.
type CertificateGroupStore interface {
	CertificateStore
	// StoreGroupTrustList persists the trust list of a certificate group.
	StoreGroupTrustList(ctx context.Context, certificateGroup *ua.NodeID, tl *ua.TrustListDataType) error
	// StoreGroupCertificate persists a certificate of a certificate group
	// (for the DefaultHttpsGroup: HttpsCertificateType). issuers are those
	// UpdateCertificate got for a certificate that is no application
	// instance certificate.
	StoreGroupCertificate(ctx context.Context, certificateGroup, certificateType *ua.NodeID, cert []byte, issuers [][]byte, key crypto.Signer) error
}

// CertificateDeleteStore is a CertificateStore that also persists the
// deletion of a certificate (DeleteCertificate of Part 12 1.05 §7.10, and
// ResetToServerDefaults for a certificate the defaults do not have).
// Without it a deletion is not persisted.
type CertificateDeleteStore interface {
	CertificateStore
	// DeleteGroupCertificate forgets the certificate of the type of a
	// certificate group.
	DeleteGroupCertificate(ctx context.Context, certificateGroup, certificateType *ua.NodeID) error
}

// WithPushManagement enables certificate management by the push model of
// Part 12 §7. See [PushManagement].
func WithPushManagement(pm PushManagement) Option {
	// The keys of the application: Public read once, here.
	groups := slices.Clone(pm.CertificateGroups)
	for i := range groups {
		certs := slices.Clone(groups[i].Certificates)
		for j := range certs {
			certs[j].PrivateKey = signercache.Wrap(certs[j].PrivateKey)
		}
		groups[i].Certificates = certs
	}
	pm.CertificateGroups = groups
	return func(s *serverConfig) error {
		if pm.MaxTrustListSize == 0 {
			pm.MaxTrustListSize = defaultMaxTrustListSize
		}
		if pm.MaxRejectedCertificates <= 0 {
			pm.MaxRejectedCertificates = 64
		}
		for _, tl := range []*ua.TrustListDataType{pm.TrustList, pm.HTTPSTrustList, pm.UserTokenTrustList} {
			if _, sc := newTrustList(tl, pm.MaxTrustListSize); sc != ua.StatusOK {
				return fmt.Errorf("server: WithPushManagement: invalid trust list: %w", sc)
			}
		}
		if pm.HTTPSClientCertificates < HTTPSClientCertificatesIgnore || pm.HTTPSClientCertificates > HTTPSClientCertificatesRequire {
			return fmt.Errorf("server: WithPushManagement: invalid HTTPSClientCertificates %d", pm.HTTPSClientCertificates)
		}
		for _, o := range []ua.TrustListValidationOptions{pm.HTTPSTrustListValidation, pm.UserTokenTrustListValidation} {
			if _, err := trustlist.ParseValidation(o); err != nil {
				return fmt.Errorf("server: WithPushManagement: %w", err)
			}
		}
		groups, err := checkCertificateGroups(pm.CertificateGroups, pm.MaxTrustListSize)
		if err != nil {
			return fmt.Errorf("server: WithPushManagement: %w", err)
		}
		pm.CertificateGroups = groups
		if pm.TrustListUpdateFrequency < 0 {
			return fmt.Errorf("server: WithPushManagement: negative TrustListUpdateFrequency")
		}
		if a := pm.Alarms; a != nil {
			if a.ExpirationLimit < 0 || a.CheckInterval < 0 {
				return fmt.Errorf("server: WithPushManagement: negative alarm durations")
			}
			cp := *a
			if cp.ExpirationLimit == 0 {
				cp.ExpirationLimit = 14 * 24 * time.Hour
			}
			if cp.CheckInterval == 0 {
				cp.CheckInterval = time.Minute
			}
			pm.Alarms = &cp
		}
		s.push = &pm
		return nil
	}
}

// groupKind is one of the certificate groups of the server.
type groupKind int

const (
	groupApplication groupKind = iota
	groupHTTPS
	groupUserToken
	// numDefaultGroups is the number of default groups; the groups of
	// PushManagement.CertificateGroups follow.
	numDefaultGroups
)

// certGroup is a certificate group (Part 12 §7.8.3) with its trust list.
type certGroup struct {
	kind groupKind
	name string
	// node and trustList are the NodeIds of the group and its TrustList
	// (nil for an application-defined group of a server without
	// ServerConfiguration).
	node, trustList *ua.NodeID
	// def are the standard NodeIds of a default group, nil for an
	// application-defined one.
	def *groupDef
	// initialTrust is the trust list the group starts with.
	initialTrust *ua.TrustListDataType
	// validation are the options of the validation against the trust list.
	validation trustlist.Options
	// custom are the certificates of an application-defined group.
	custom *customGroup

	trust      atomic.Pointer[trustList]
	lastUpdate atomic.Int64 // UnixNano of the last change of the trust list

	// file are the handles of the TrustList file (Part 12 §7.8.2.1); nil
	// until the server is built.
	file *FileObject
	// opening counts the Opens, OpenWithMasks and closes of CloseAndUpdate
	// of the file that run without pushManager.mu, its guard:
	// AddCertificate and RemoveCertificate count them as open handles.
	// resets counts the resets to the defaults: a handle opened while one
	// ran is closed, as the reset closes the others.
	opening int
	resets  uint64

	// nodes are the properties that change.
	nodes []*ua.NodeID
}

func (g *certGroup) nodeID() *ua.NodeID      { return g.node }
func (g *certGroup) trustListID() *ua.NodeID { return g.trustList }

// tlsIdentity is the certificate of the DefaultHttpsGroup: the TLS
// certificate of the opc.https and opc.wss endpoints.
type tlsIdentity struct {
	cert    []byte
	issuers [][]byte
	key     crypto.Signer
	tls     *tlsCertificate
}

// identitySnapshot is what ResetToServerDefaults restores.
type identitySnapshot struct {
	certificate []byte
	privateKey  *rsa.PrivateKey
	identities  []applicationIdentity
	https       *tlsIdentity
}

// certs returns the application instance certificates of the snapshot as
// identityCerts does.
func (snap identitySnapshot) certs() []applicationIdentity {
	var out []applicationIdentity
	if len(snap.certificate) > 0 && snap.privateKey != nil {
		out = append(out, applicationIdentity{certificate: snap.certificate, key: snap.privateKey})
	}
	for _, id := range snap.identities {
		if !slices.ContainsFunc(out, func(x applicationIdentity) bool { return string(x.certificate) == string(id.certificate) }) {
			out = append(out, id)
		}
	}
	return out
}

// pushManager is the state of push certificate management.
type pushManager struct {
	s   *Server
	cfg PushManagement

	// groups are the default groups, by groupKind, and those of
	// PushManagement.CertificateGroups.
	groups []*certGroup
	// appTypes are the CertificateTypes the DefaultApplicationGroup started
	// with: a certificate of one of them that DeleteCertificate removed may
	// be added again.
	appTypes []uint32

	// https is the certificate of the DefaultHttpsGroup (nil: none).
	https atomic.Pointer[tlsIdentity]

	// initial is the configuration the server started with.
	initial identitySnapshot

	// mu guards the push state below and the opening of the groups. It is
	// released with unlock, which then runs after: the work of a change
	// that calls application code or the files of the groups, which runs
	// without mu.
	mu    sync.Mutex
	after []func()
	tx    *pushTx
	// writing: a change is being written to the Store, which is called
	// without mu (storeLocked). The changes are refused meanwhile with
	// Bad_ServerTooBusy (busyLocked); the trust lists and certificates are
	// read as they were.
	writing bool
	// masksRead, a test seam, is called by OpenWithMasks after it read the
	// trust list, without mu.
	masksRead func()
	// csrKeys are the keys CreateSigningRequest generated, by group and
	// certificate type, for the certificate UpdateCertificate brings.
	csrKeys map[certKey]crypto.Signer

	diagMu sync.Mutex
	diag   txDiagnostics

	rejMu    sync.Mutex
	rejected [][]byte

	// nodes are the properties of ServerConfiguration that change.
	nodes []*ua.NodeID

	alarms *certAlarms
	// now is the clock of the alarms and the transaction diagnostics.
	now func() time.Time
	// trustNow is the clock of the validation against the trust lists.
	trustNow func() time.Time
	// userTrust counts the changes of the trust list of the
	// DefaultUserTokenGroup.
	userTrust atomic.Uint64
}

// certKey names a certificate of a group.
type certKey struct {
	group    groupKind
	certType uint32
}

// pushTx is a transaction (Part 12 §7.10.2): the changes of one session
// that ApplyChanges applies together.
type pushTx struct {
	session *ua.NodeID
	trust   map[groupKind]*trustList // the trust lists that change
	certs   map[certKey]*pendingCert
}

// pendingCert is a certificate UpdateCertificate or
// CreateSelfSignedCertificate brought.
type pendingCert struct {
	key     certKey
	old     []byte // the certificate it replaces
	cert    []byte
	issuers [][]byte
	priv    crypto.Signer
	// leaf is the parsed certificate and trust the trust list it was
	// validated with, of an application instance certificate that
	// UpdateCertificate brought.
	leaf  *x509.Certificate
	trust *trustList
}

// deletes reports whether the change deletes the certificate
// (DeleteCertificate).
func (p *pendingCert) deletes() bool { return p.cert == nil }

func newPushManager(cfg *PushManagement, sc *serverConfig) *pushManager {
	m := &pushManager{
		cfg:      *cfg,
		csrKeys:  map[certKey]crypto.Signer{},
		now:      time.Now,
		trustNow: time.Now,
	}
	m.diag.result = ua.StatusOK
	initial := [numDefaultGroups]*ua.TrustListDataType{cfg.TrustList, cfg.HTTPSTrustList, cfg.UserTokenTrustList}
	// The options are checked by WithPushManagement.
	https, _ := trustlist.ParseValidation(cfg.HTTPSTrustListValidation)
	user, _ := trustlist.ParseValidation(cfg.UserTokenTrustListValidation)
	validation := [numDefaultGroups]trustlist.Options{sc.clientOptions(), https, user}
	for k := range numDefaultGroups {
		d := &groupDefs[k]
		m.addGroup(&certGroup{
			name: d.name, def: d, initialTrust: initial[k], validation: validation[k],
			node: ua.NewNumericNodeID(0, d.node), trustList: ua.NewNumericNodeID(0, d.trustList),
		})
	}
	for _, cg := range cfg.CertificateGroups {
		m.addGroup(newCustomGroup(cg))
	}
	m.initial = identitySnapshot{
		certificate: sc.certificate,
		privateKey:  sc.privateKey,
		identities:  slices.Clone(sc.identities),
		https:       initialTLSIdentity(sc),
	}
	m.https.Store(m.initial.https)
	for _, x := range m.initial.certs() {
		if t, ok := certTypeOf(x.certificate); ok && !slices.Contains(m.appTypes, t) {
			m.appTypes = append(m.appTypes, t)
		}
	}
	return m
}

// addGroup adds a group with its initial trust list.
func (m *pushManager) addGroup(g *certGroup) {
	g.kind = groupKind(len(m.groups))
	tl, _ := newTrustList(g.initialTrust, m.cfg.MaxTrustListSize) // checked by the option
	g.trust.Store(tl)
	g.lastUpdate.Store(time.Now().UnixNano())
	m.groups = append(m.groups, g)
}

// group returns the group of a CertificateGroupId: a null NodeId is the
// DefaultApplicationGroup (Part 12 §7.10.4).
func (m *pushManager) group(n *ua.NodeID) (*certGroup, bool) {
	if isNullNodeID(n) {
		return m.groups[groupApplication], true
	}
	for _, g := range m.groups {
		if g.node != nil && g.node.Equal(n) {
			return g, true
		}
	}
	return nil, false
}

// check validates a certificate (chain) against the trust list of a group
// with the validation options of the group; a rejected certificate goes to
// the rejected list.
func (m *pushManager) check(k groupKind, der []byte) certCheck {
	return m.checkWith(k, m.groups[k].validation, der, m.trustNow())
}

func (m *pushManager) checkWith(k groupKind, o trustlist.Options, der []byte, now time.Time) certCheck {
	c := checkTrustList(m.groups[k].trust.Load().list, o, der, now)
	if c.err != nil {
		if leaf, err := uapolicy.LeafCertificate(der); err == nil {
			der = leaf.Raw
		}
		m.reject(der)
	}
	return c
}

// validateWith is check with the audit events of the validation, for a
// certificate that no Service passed.
func (m *pushManager) validateWith(k groupKind, der []byte) ua.StatusCode {
	// The certificate is of no known role: the step Certificate Usage of a
	// client application instance certificate is not made, nor that of its
	// cA flag. An application instance certificate issues none, whatever the
	// options (OPC 10000-6 §6.2.2 Table 50).
	o := m.groups[k].validation
	o.Peer, o.Usage, o.SuppressUsage = false, trustlist.UsageNone, false
	c := m.checkWith(k, o, der, m.trustNow())
	if m.s != nil {
		m.s.auditCheck(der, c)
	}
	return c.status()
}

// checkClient validates the client certificate (chain) against the trust list
// of the DefaultApplicationGroup.
func (m *pushManager) checkClient(der []byte) certCheck {
	if len(der) == 0 {
		return certCheck{} // no certificate presented; non-certificate channel
	}
	return m.check(groupApplication, der)
}

// checkUser validates the certificate of an X.509 user identity token against
// the trust list of the DefaultUserTokenGroup.
func (m *pushManager) checkUser(der []byte) certCheck { return m.check(groupUserToken, der) }

// recheckUser is checkUser for the certificate of an identity that a session
// has. That the certificate expired since is left to expireIdentities, which
// takes the identity and keeps the session (Part 4 §7.40.5).
func (m *pushManager) recheckUser(der []byte) certCheck {
	o, now := m.groups[groupUserToken].validation, m.trustNow()
	leaf, err := uapolicy.LeafCertificate(der)
	o.SuppressValidityPeriod = err == nil && now.After(leaf.NotAfter)
	return m.checkWith(groupUserToken, o, der, now)
}

// validateClient is the ClientCertificateValidator of a server with push
// management: the client certificate (chain) against the trust list of the
// DefaultApplicationGroup.
func (m *pushManager) validateClient(der []byte) error {
	if c := m.checkClient(der); c.err != nil {
		return c.status()
	}
	return nil
}

// userValidator returns the X509UserValidator of a server with push
// management: the certificate of an X.509 user identity token must be
// trusted by the DefaultUserTokenGroup, and then by next if set.
func (m *pushManager) userValidator(next X509UserValidator) X509UserValidator {
	return func(der []byte) error {
		c := m.checkUser(der)
		if c.err != nil {
			return fmt.Errorf("server: user certificate rejected by the DefaultUserTokenGroup: %w", c.err)
		}
		if m.s != nil {
			m.s.auditCheck(der, c)
		}
		if next != nil {
			return next(der)
		}
		return nil
	}
}

// reject adds a certificate to the rejected list, the latest last.
func (m *pushManager) reject(der []byte) {
	m.rejMu.Lock()
	defer m.rejMu.Unlock()
	m.rejected = slices.DeleteFunc(m.rejected, func(x []byte) bool { return string(x) == string(der) })
	m.rejected = append(m.rejected, slices.Clone(der))
	if over := len(m.rejected) - m.cfg.MaxRejectedCertificates; over > 0 {
		m.rejected = slices.Delete(m.rejected, 0, over)
	}
}

func (m *pushManager) rejectedList() [][]byte {
	m.rejMu.Lock()
	defer m.rejMu.Unlock()
	return slices.Clone(m.rejected)
}

// authorize checks the caller of a certificate management method: a
// session on "an encrypted channel" (Part 12 §7.4; Bad_SecurityModeInsufficient
// otherwise) with the SecurityAdmin role or what the Authorizer allows
// (Bad_UserAccessDenied otherwise).
func (m *pushManager) authorize(ctx context.Context, method string) (*MethodCaller, ua.StatusCode) {
	c, ok := callerOf(ctx)
	if !ok || c.SessionID == nil {
		return nil, ua.StatusBadUserAccessDenied
	}
	if !channelsec.Encrypted(ctx, c.SecurityMode) {
		return nil, ua.StatusBadSecurityModeInsufficient
	}
	if a := m.cfg.Authorizer; a != nil {
		if sc := authorizedBy(ctx, method, decided(a(ctx, c.clone(), method))); sc != ua.StatusOK {
			return nil, sc
		}
		return c, ua.StatusOK
	}
	admin := ua.RoleSecurityAdmin.NodeID()
	if !slices.ContainsFunc(c.Roles, func(r *ua.NodeID) bool { return r.Equal(admin) }) {
		return nil, ua.StatusBadUserAccessDenied
	}
	return c, ua.StatusOK
}

// register serves a certificate management method with f, and reports the
// audit events of the calls that the Call service refuses.
func (m *pushManager) register(object, method *ua.NodeID, name string, f func(ctx context.Context, caller *MethodCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode)) {
	m.s.registerModuleMethod(object, method, m.method(name, f))
	m.s.AuditRefusedCalls(object, method, func(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant, sc ua.StatusCode) {
		m.s.auditPush(ctx, &pushReport{}, name, object, method, args, nil, sc)
	})
}

// method wraps a certificate management method with authorize and the audit
// events of the call.
func (m *pushManager) method(name string, f func(ctx context.Context, caller *MethodCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode)) MethodHandler {
	return func(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		report := &pushReport{invalidURI: m.s.cfg.applicationURI}
		c, sc := m.authorize(ctx, name)
		var out []*ua.Variant
		if sc == ua.StatusOK {
			out, sc = f(context.WithValue(ctx, pushReportKey{}, report), c, args)
		}
		m.s.auditPush(ctx, report, name, object, method, args, out, sc)
		return out, sc
	}
}

// txLocked returns the transaction of the session, which it starts if
// needed. A transaction of another session that is still open makes it
// fail with Bad_TransactionPending; one of a closed session is dropped.
func (m *pushManager) txLocked(session *ua.NodeID) (*pushTx, ua.StatusCode) {
	if sc := m.busyLocked(); sc != ua.StatusOK {
		return nil, sc
	}
	if m.tx != nil && !m.tx.session.Equal(session) {
		if m.s != nil && m.s.sb.hasID(m.tx.session) {
			return nil, ua.StatusBadTransactionPending
		}
		m.tx = nil
		m.endDiagnostics(ua.StatusBadSessionClosed)
	}
	if m.tx == nil {
		m.tx = &pushTx{session: session, trust: map[groupKind]*trustList{}, certs: map[certKey]*pendingCert{}}
		m.startDiagnostics()
	}
	return m.tx, ua.StatusOK
}

// sessionEnded cancels the transaction of a session that ended:
// "Transactions are automatically cancelled when the Session that created it
// is closed" (OPC 10000-12 §7.10.2) and "all pending changes are discarded"
// (§7.10.9). The server tells it every end of a session (sessionRemoved);
// txLocked still drops a transaction whose session is gone.
func (m *pushManager) sessionEnded(session *ua.NodeID) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.unlock()
	// A transaction being written ends with its write.
	if m.tx != nil && m.tx.session.Equal(session) && !m.writing {
		m.tx = nil
		m.endDiagnostics(ua.StatusBadSessionClosed)
	}
}

// otherTxLocked reports whether a session other than session, which is
// still open, has a transaction.
func (m *pushManager) otherTxLocked(session *ua.NodeID) bool {
	return m.tx != nil && !m.tx.session.Equal(session) && m.s != nil && m.s.sb.hasID(m.tx.session)
}

// baseTrustLocked is the trust list of the group a change of the session
// starts from: that of its transaction or the active one.
func (m *pushManager) baseTrustLocked(g *certGroup, session *ua.NodeID) *trustList {
	if m.tx != nil && m.tx.session.Equal(session) {
		if tl := m.tx.trust[g.kind]; tl != nil {
			return tl
		}
	}
	return g.trust.Load()
}

// changeTrustLocked records a new trust list of the group for the session:
// in its transaction, or at once with ApplyImmediately. It reports whether
// ApplyChanges is required.
func (m *pushManager) changeTrustLocked(ctx context.Context, session *ua.NodeID, g *certGroup, tl *trustList) (bool, ua.StatusCode) {
	tx, sc := m.txLocked(session)
	if sc != ua.StatusOK {
		return false, sc
	}
	tx.trust[g.kind] = tl
	m.affected(g.trustListID(), nil)
	if m.cfg.ApplyImmediately {
		return false, m.applyLocked(ctx)
	}
	return true, ua.StatusOK
}

// addCertLocked records a new certificate for the session: in its
// transaction, or at once with ApplyImmediately. It reports whether
// ApplyChanges is required.
func (m *pushManager) addCertLocked(ctx context.Context, session *ua.NodeID, g *certGroup, p *pendingCert) (bool, ua.StatusCode) {
	tx, sc := m.txLocked(session)
	if sc != ua.StatusOK {
		return false, sc
	}
	tx.certs[p.key] = p
	m.affected(nil, g.nodeID())
	if m.cfg.ApplyImmediately {
		return false, m.applyLocked(ctx)
	}
	return true, ua.StatusOK
}

// storeLocked persists the trust lists and certificates: in one write with
// a CertificateBatchStore, otherwise group by group and certificate by
// certificate. reset marks ResetToServerDefaults, now the LastUpdateTime of
// the trust lists. A Store that panics fails the store as an error of it
// does, with Bad_InternalError.
func (m *pushManager) storeLocked(ctx context.Context, trust map[groupKind]*trustList, certs []*pendingCert, reset bool, now time.Time) (sc ua.StatusCode) {
	if m.cfg.Store == nil {
		return ua.StatusOK
	}
	// The Store is application code: it is called without mu, also when it
	// panics or ends the goroutine (runtime.Goexit), and no other change
	// is made meanwhile (writing). The changes follow a store that returned.
	m.writing = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.writing = false
	}()
	return m.store(ctx, trust, certs, reset, now)
}

// busyLocked refuses a change while another is written to the Store
// (writing): Bad_ServerTooBusy, the change may be repeated.
func (m *pushManager) busyLocked() ua.StatusCode {
	if m.writing {
		return ua.StatusBadServerTooBusy
	}
	return ua.StatusOK
}

// store is storeLocked without mu. trust and certs are those of the change,
// which no other changes meanwhile.
func (m *pushManager) store(ctx context.Context, trust map[groupKind]*trustList, certs []*pendingCert, reset bool, now time.Time) (sc ua.StatusCode) {
	st := m.cfg.Store
	defer func() {
		if r := recover(); r != nil {
			logPanic(m.logger(), "storing certificates and trust lists", r)
			m.storeFailed(trust, certs)
			sc = ua.StatusBadInternalError
		}
	}()
	if bs, ok := st.(CertificateBatchStore); ok {
		return m.storeBatch(ctx, bs, trust, certs, reset, now)
	}
	gs, all := st.(CertificateGroupStore)
	ds, deletes := st.(CertificateDeleteStore)
	fail := func(target *ua.NodeID, what string, err error) ua.StatusCode {
		m.logger().Warn("push management: storing "+what+" failed", "error", err)
		m.recordError(target, ua.StatusBadInternalError, "storing "+what+" failed")
		return ua.StatusBadInternalError
	}
	for _, g := range m.groups {
		tl := trust[g.kind]
		if tl == nil {
			continue
		}
		var err error
		switch {
		case all:
			err = gs.StoreGroupTrustList(ctx, g.nodeID(), cloneTrustListData(tl.data))
		case g.kind == groupApplication:
			err = st.StoreTrustList(ctx, cloneTrustListData(tl.data))
		}
		if err != nil {
			return fail(g.trustListID(), "the trust list", err)
		}
	}
	for _, p := range certs {
		g := m.groups[p.key.group]
		typ := ua.NewNumericNodeID(0, p.key.certType)
		var err error
		switch {
		case p.deletes():
			if deletes {
				err = ds.DeleteGroupCertificate(ctx, g.nodeID(), typ)
			}
		case all:
			err = gs.StoreGroupCertificate(ctx, g.nodeID(), typ, slices.Clone(p.cert), slices.Clone(p.issuers), p.priv)
		case p.key.group == groupApplication:
			err = st.StoreCertificate(ctx, typ, slices.Clone(p.cert), slices.Clone(p.issuers), p.priv)
		}
		if err != nil {
			return fail(g.nodeID(), "the certificate", err)
		}
	}
	return ua.StatusOK
}

// checkDeletesLocked refuses the deletion of a certificate that endpoints
// use: "Certificates that are referenced by EndpointDescriptions shall not
// be deleted. This determination happens when ApplyChanges is called"
// (Part 12 1.05 §7.10, DeleteCertificate). An application instance
// certificate is in use when an endpoint advertises it or it is the
// certificate the channels of the server start with; the certificate of
// the DefaultHttpsGroup while the server has opc.https or opc.wss
// endpoints.
func (m *pushManager) checkDeletesLocked(certs []*pendingCert) ua.StatusCode {
	for _, p := range certs {
		if !p.deletes() || p.old == nil {
			continue
		}
		inUse := false
		switch p.key.group {
		case groupApplication:
			primary, _ := m.s.cfg.primaryIdentity()
			inUse = string(primary) == string(p.old) || slices.ContainsFunc(m.s.Endpoints(), func(ep *ua.EndpointDescription) bool {
				return trustlist.SameCertificate(ep.ServerCertificate, p.old)
			})
		case groupHTTPS:
			inUse = len(m.s.cfg.https.endpoints) > 0 || len(m.s.cfg.wss.endpoints) > 0
		default:
		}
		if inUse {
			m.recordError(m.groups[p.key.group].nodeID(), ua.StatusBadInvalidState, "the certificate to delete is in use by an endpoint")
			return ua.StatusBadInvalidState
		}
	}
	return ua.StatusOK
}

// checkCertsLocked validates the new application instance certificates with
// the trust lists that are applied with them: "the Server verifies that all the
// changes are consistent" (Part 12 §7.10.2), and the issuers of a certificate
// are those of the TrustList (§7.10.5). UpdateCertificate did it with the trust
// list of the transaction at that time.
func (m *pushManager) checkCertsLocked(report *pushReport, certs []*pendingCert, trust map[groupKind]*trustList) ua.StatusCode {
	for _, p := range certs {
		tl := trust[p.key.group]
		if p.leaf == nil || tl == nil || tl == p.trust {
			continue
		}
		check := tl.verifyOwn(p.leaf)
		report.checked(p.cert, check)
		if check.err != nil {
			m.logger().Info("push management: certificate rejected", "error", check.err)
			m.recordError(m.groups[p.key.group].nodeID(), check.status(),
				fmt.Sprintf("the trust list does not validate the new certificate %q: %v", p.leaf.Subject, check.err))
			return check.status()
		}
	}
	return ua.StatusOK
}

// applyLocked applies the transaction (ApplyChanges, Part 12 §7.10.9): the
// trust lists for the validation of new channels, sessions and TLS
// connections, and the certificates for new channels and TLS connections.
// Channels that are open keep the server certificate until they are closed;
// those whose client certificate the new trust list does not accept are
// closed (recheckChannels).
//
// "When ApplyChanges is called the Server verifies that all the changes are
// consistent and can be applied without errors. If any errors are found
// then all changes are discarded" (Part 12 §7.10.2): a certificate that the
// new trust list does not validate, a certificate to delete that is in use,
// and a failure of the Store, end the transaction with nothing applied.
func (m *pushManager) applyLocked(ctx context.Context) ua.StatusCode {
	tx := m.tx
	if tx == nil {
		return ua.StatusOK
	}
	certs := sortedCerts(tx.certs)
	now := time.Now()
	report := pushReportOf(ctx)
	sc := m.checkDeletesLocked(certs)
	if sc == ua.StatusOK {
		sc = m.checkCertsLocked(report, certs, tx.trust)
	}
	if sc == ua.StatusOK {
		sc = m.storeLocked(ctx, tx.trust, certs, false, now)
	}
	m.tx = nil
	if sc != ua.StatusOK {
		m.endDiagnostics(sc)
		return sc
	}
	m.putTrustLocked(tx.trust, now)
	for _, g := range m.groups {
		if tx.trust[g.kind] != nil {
			report.trustListChanged(g)
		}
	}
	before := m.currentCerts()
	appCerts := false
	for _, p := range certs {
		m.applyCert(p)
		appCerts = appCerts || p.key.group == groupApplication
		delete(m.csrKeys, p.key)
	}
	m.reportCerts(report, before)
	if appCerts {
		m.s.initEndpoints()
	} else {
		m.updateIssuersLocked(tx.trust)
	}
	m.recheckLocked(tx.trust)
	m.endDiagnostics(ua.StatusOK)
	m.evaluateAlarms()
	go m.changed()
	return ua.StatusOK
}

// putTrustLocked puts trust lists in place.
func (m *pushManager) putTrustLocked(trust map[groupKind]*trustList, now time.Time) {
	for k, tl := range trust {
		m.groups[k].trust.Store(tl)
		m.groups[k].lastUpdate.Store(now.UnixNano())
	}
}

// updateIssuersLocked has the endpoints advertise the issuers of the new trust
// list of the DefaultApplicationGroup (IssuerCertificates).
func (m *pushManager) updateIssuersLocked(trust map[groupKind]*trustList) {
	if trust[groupApplication] != nil && m.s.cfg.sendIssuers {
		m.s.initEndpoints()
	}
}

// caCertificates returns the CA certificates of the trust list of the
// DefaultApplicationGroup.
func (m *pushManager) caCertificates() []*x509.Certificate {
	l := m.groups[groupApplication].trust.Load().list
	return slices.DeleteFunc(slices.Concat(l.Issuers(), l.Trusted()), func(c *x509.Certificate) bool { return !isCACertificate(c) })
}

// setTrust replaces the trust list of a group for the application, as a
// transaction of its own that is applied at once.
func (m *pushManager) setTrust(ctx context.Context, g *certGroup, d *ua.TrustListDataType) ua.StatusCode {
	tl, sc := newTrustList(d, m.cfg.MaxTrustListSize)
	if sc != ua.StatusOK {
		return sc
	}
	m.mu.Lock()
	defer m.unlock()
	if sc := m.busyLocked(); sc != ua.StatusOK {
		return sc
	}
	if m.otherTxLocked(nil) {
		return ua.StatusBadTransactionPending
	}
	if m.openLocked(g) {
		return ua.StatusBadInvalidState
	}
	if m.tx != nil { // of a session that has ended
		m.tx = nil
		m.endDiagnostics(ua.StatusBadSessionClosed)
	}
	trust, now := map[groupKind]*trustList{g.kind: tl}, time.Now()
	if sc := m.storeLocked(ctx, trust, nil, false, now); sc != ua.StatusOK {
		return sc
	}
	m.putTrustLocked(trust, now)
	m.updateIssuersLocked(trust)
	m.recheckLocked(trust)
	m.evaluateAlarms()
	go m.changed()
	return ua.StatusOK
}

// recheckLocked re-evaluates the certificates of the open channels, sessions
// and TLS connections against the trust lists that changed (recheckChannels,
// recheckSessions, recheckTLS). A caller whose own certificate is not accepted any longer
// gets the response first: "Note that some Clients may not be able to
// reconnect because they are no longer trusted" (Part 12 §7.10.9).
func (m *pushManager) recheckLocked(trust map[groupKind]*trustList) {
	app, user := trust[groupApplication] != nil, trust[groupUserToken] != nil
	if user {
		m.userTrust.Add(1)
	}
	if app {
		// The channels are checked with the validator of the application,
		// once mu is released.
		m.after = append(m.after, m.s.recheckChannels)
	}
	if trust[groupHTTPS] != nil && m.cfg.HTTPSClientCertificates != HTTPSClientCertificatesIgnore {
		m.s.cb.spawn(m.s.recheckTLS)
	}
	if app || user {
		m.s.cb.spawn(func() { m.s.recheckSessions(app, user) })
	}
}

// unlock releases mu and then runs the work queued for after it: that of
// the caller, and while the Store ran without mu (storeLocked) that of
// another holder, which runs it then.
func (m *pushManager) unlock() {
	after := m.after
	m.after = nil
	m.mu.Unlock()
	runAll(after)
}

// runAll runs fs in order; one that panics does not stop the others, and
// the panic goes on after them.
func runAll(fs []func()) {
	if len(fs) == 0 {
		return
	}
	defer runAll(fs[1:])
	fs[0]()
}

// userChanges is the number of changes of the trust list of the
// DefaultUserTokenGroup.
func (m *pushManager) userChanges() uint64 {
	if m == nil {
		return 0
	}
	return m.userTrust.Load()
}

// applyCert puts a new certificate of a group in place or removes a
// deleted one.
func (m *pushManager) applyCert(p *pendingCert) {
	g := m.groups[p.key.group]
	switch {
	case p.key.group == groupApplication:
		switch {
		case p.deletes():
			m.s.cfg.removeIdentity(p.old)
		case p.old == nil:
			m.s.cfg.addIdentity(p.cert, p.priv)
		default:
			m.s.cfg.replaceIdentity(p.old, p.cert, p.priv)
		}
	case p.key.group == groupHTTPS:
		if p.deletes() {
			m.https.Store(nil)
		} else {
			m.https.Store(newTLSIdentity(p.cert, p.issuers, p.priv))
		}
	case g.custom != nil:
		g.custom.set(p)
	}
}

func sortedCerts(certs map[certKey]*pendingCert) []*pendingCert {
	out := make([]*pendingCert, 0, len(certs))
	for _, p := range certs {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b *pendingCert) int {
		if a.key.group != b.key.group {
			return int(a.key.group) - int(b.key.group)
		}
		return int(a.key.certType) - int(b.key.certType)
	})
	return out
}

func (m *pushManager) logger() *callback.Logger { return m.s.cfg.logger }

// changed notifies the monitored items of the properties that changed.
func (m *pushManager) changed() {
	for _, n := range m.nodes {
		m.s.notifyLater(n)
	}
	for _, g := range m.groups {
		for _, n := range g.nodes {
			m.s.notifyLater(n)
		}
	}
}

// replaceIdentity replaces the application instance certificate old, with
// its key, by cert and key, wherever the server has it.
func (s *serverConfig) replaceIdentity(old, cert []byte, key crypto.Signer) {
	s.idMu.Lock()
	defer s.idMu.Unlock()
	if string(s.certificate) == string(old) {
		s.certificate = cert
		if rk, ok := key.(*rsa.PrivateKey); ok && s.privateKey != nil {
			s.privateKey = rk
		}
	}
	for i := range s.identities {
		if string(s.identities[i].certificate) == string(old) {
			s.identities[i] = applicationIdentity{certificate: cert, key: key}
		}
	}
}

// addIdentity adds an application instance certificate with its key.
func (s *serverConfig) addIdentity(cert []byte, key crypto.Signer) {
	s.idMu.Lock()
	defer s.idMu.Unlock()
	s.identities = append(s.identities, applicationIdentity{certificate: cert, key: key})
	if s.certificate == nil {
		s.certificate = cert
		if rk, ok := key.(*rsa.PrivateKey); ok {
			s.privateKey = rk
		}
	}
}

// removeIdentity removes an application instance certificate, which is not
// the Certificate / PrivateKey pair (checkDeletesLocked).
func (s *serverConfig) removeIdentity(cert []byte) {
	s.idMu.Lock()
	defer s.idMu.Unlock()
	s.identities = slices.DeleteFunc(slices.Clone(s.identities), func(x applicationIdentity) bool {
		return string(x.certificate) == string(cert)
	})
}

// restoreIdentities puts back the application instance certificates of a
// snapshot.
func (s *serverConfig) restoreIdentities(snap identitySnapshot) {
	s.idMu.Lock()
	defer s.idMu.Unlock()
	s.certificate = snap.certificate
	s.privateKey = snap.privateKey
	s.identities = slices.Clone(snap.identities)
}

// identityCerts returns the application instance certificates of the
// server with their keys: the Certificate / PrivateKey pair first.
func (s *serverConfig) identityCerts() []applicationIdentity {
	s.idMu.RLock()
	defer s.idMu.RUnlock()
	var out []applicationIdentity
	if len(s.certificate) > 0 && s.privateKey != nil {
		out = append(out, applicationIdentity{certificate: s.certificate, key: s.privateKey})
	}
	for _, id := range s.identities {
		if !slices.ContainsFunc(out, func(x applicationIdentity) bool { return string(x.certificate) == string(id.certificate) }) {
			out = append(out, id)
		}
	}
	return out
}

// TrustList returns the trust list the server validates client
// certificates against (that of the DefaultApplicationGroup), nil without
// push management.
func (s *Server) TrustList() *ua.TrustListDataType {
	if s.push == nil {
		return nil
	}
	return cloneTrustListData(s.push.groups[groupApplication].trust.Load().data)
}

// GroupTrustList returns the trust list of a certificate group
// (DefaultApplicationGroup, DefaultHttpsGroup or DefaultUserTokenGroup of
// ServerConfiguration), nil without push management or for another node.
func (s *Server) GroupTrustList(certificateGroup *ua.NodeID) *ua.TrustListDataType {
	if s.push == nil || isNullNodeID(certificateGroup) {
		return nil
	}
	g, ok := s.push.group(certificateGroup)
	if !ok {
		return nil
	}
	return cloneTrustListData(g.trust.Load().data)
}

// SetGroupTrustList replaces the trust list of a certificate group of push
// management, for a server that pulls its trust lists from a GDS (OPC 10000-12
// §7.6) and has to have new revocation lists before those it has expire. It
// takes effect at once, as ApplyChanges does for the one of a Client: it is
// written to the Store, and the open SecureChannels and the Sessions whose
// certificate it does not accept are closed.
//
// The error is Bad_TransactionPending while a Client changes certificates or
// trust lists (§7.10.2), and Bad_InvalidState while it has the TrustList
// open; call again later. The current list stays when there is an error.
func (s *Server) SetGroupTrustList(ctx context.Context, certificateGroup *ua.NodeID, tl *ua.TrustListDataType) error {
	if s.push == nil {
		return ua.StatusBadNotSupported
	}
	if tl == nil || isNullNodeID(certificateGroup) {
		return ua.StatusBadInvalidArgument
	}
	g, ok := s.push.group(certificateGroup)
	if !ok {
		return ua.StatusBadInvalidArgument
	}
	if sc := s.push.setTrust(ctx, g, tl); sc != ua.StatusOK {
		return sc
	}
	return nil
}

// HTTPSCertificate returns the certificate of the DefaultHttpsGroup, the
// TLS certificate of the opc.https and opc.wss endpoints of a server with
// push management (nil without one).
func (s *Server) HTTPSCertificate() []byte {
	if s.push == nil {
		return nil
	}
	if x := s.push.https.Load(); x != nil {
		return slices.Clone(x.cert)
	}
	return nil
}

// RejectedCertificates returns the certificates the server rejected most
// recently (what GetRejectedList returns), nil without push management.
func (s *Server) RejectedCertificates() [][]byte {
	if s.push == nil {
		return nil
	}
	return s.push.rejectedList()
}

// groupDef holds the NodeIds of a certificate group of ServerConfiguration.
type groupDef struct {
	name                                                                 string
	node, trustList, certTypes                                           uint32
	size, writable, userWritable, openCount, lastUpdate, updateFrequency uint32
	open, close, read, write, getPosition, setPosition, openWithMasks    uint32
	closeAndUpdate, addCertificate, removeCertificate                    uint32
}

// methodID returns the NodeId of a TrustList method of the group.
func (d *groupDef) methodID(name string) uint32 {
	return map[string]uint32{
		"Open":              d.open,
		"Close":             d.close,
		"Read":              d.read,
		"Write":             d.write,
		"GetPosition":       d.getPosition,
		"SetPosition":       d.setPosition,
		"OpenWithMasks":     d.openWithMasks,
		"CloseAndUpdate":    d.closeAndUpdate,
		"AddCertificate":    d.addCertificate,
		"RemoveCertificate": d.removeCertificate,
	}[name]
}

var groupDefs = [numDefaultGroups]groupDef{
	groupApplication: {
		name:              "DefaultApplicationGroup",
		node:              id.ServerConfigurationCertificateGroupsDefaultApplicationGroup,
		trustList:         id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustList,
		certTypes:         id.ServerConfigurationCertificateGroupsDefaultApplicationGroupCertificateTypes,
		size:              id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListSize,
		writable:          id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListWritable,
		userWritable:      id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListUserWritable,
		openCount:         id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListOpenCount,
		lastUpdate:        id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListLastUpdateTime,
		updateFrequency:   id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListUpdateFrequency,
		open:              id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListOpen,
		close:             id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListClose,
		read:              id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListRead,
		write:             id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListWrite,
		getPosition:       id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListGetPosition,
		setPosition:       id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListSetPosition,
		openWithMasks:     id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListOpenWithMasks,
		closeAndUpdate:    id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListCloseAndUpdate,
		addCertificate:    id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListAddCertificate,
		removeCertificate: id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListRemoveCertificate,
	},
	groupHTTPS: {
		name:              "DefaultHttpsGroup",
		node:              id.ServerConfigurationCertificateGroupsDefaultHTTPSGroup,
		trustList:         id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustList,
		certTypes:         id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupCertificateTypes,
		size:              id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustListSize,
		writable:          id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustListWritable,
		userWritable:      id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustListUserWritable,
		openCount:         id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustListOpenCount,
		lastUpdate:        id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustListLastUpdateTime,
		updateFrequency:   id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustListUpdateFrequency,
		open:              id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustListOpen,
		close:             id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustListClose,
		read:              id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustListRead,
		write:             id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustListWrite,
		getPosition:       id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustListGetPosition,
		setPosition:       id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustListSetPosition,
		openWithMasks:     id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustListOpenWithMasks,
		closeAndUpdate:    id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustListCloseAndUpdate,
		addCertificate:    id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustListAddCertificate,
		removeCertificate: id.ServerConfigurationCertificateGroupsDefaultHTTPSGroupTrustListRemoveCertificate,
	},
	groupUserToken: {
		name:              "DefaultUserTokenGroup",
		node:              id.ServerConfigurationCertificateGroupsDefaultUserTokenGroup,
		trustList:         id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustList,
		certTypes:         id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupCertificateTypes,
		size:              id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustListSize,
		writable:          id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustListWritable,
		userWritable:      id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustListUserWritable,
		openCount:         id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustListOpenCount,
		lastUpdate:        id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustListLastUpdateTime,
		updateFrequency:   id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustListUpdateFrequency,
		open:              id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustListOpen,
		close:             id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustListClose,
		read:              id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustListRead,
		write:             id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustListWrite,
		getPosition:       id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustListGetPosition,
		setPosition:       id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustListSetPosition,
		openWithMasks:     id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustListOpenWithMasks,
		closeAndUpdate:    id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustListCloseAndUpdate,
		addCertificate:    id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustListAddCertificate,
		removeCertificate: id.ServerConfigurationCertificateGroupsDefaultUserTokenGroupTrustListRemoveCertificate,
	},
}
