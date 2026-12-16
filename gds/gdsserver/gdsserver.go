// SPDX-License-Identifier: MIT

package gdsserver

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/modulemethod"

	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/gds/gdsid"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/schema"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// Defaults of Config.
const (
	DefaultCALifetime          = 10 * 365 * 24 * time.Hour
	DefaultCertificateLifetime = 365 * 24 * time.Hour
	DefaultCRLLifetime         = 30 * 24 * time.Hour
	DefaultRequestLifetime     = 24 * time.Hour
	DefaultStoreWait           = 10 * time.Second
	DefaultMaxRequests         = 8
	DefaultMaxApplications     = 10_000
	DefaultMaxCertificates     = 64
	DefaultRevocationRetention = 10 * 365 * 24 * time.Hour
	defaultCARSABits           = 3072
	defaultRSABits             = 2048
)

// DefaultCertificateTypes are the certificate types of the
// DefaultApplicationGroup of a GDS whose Config sets none: every
// application certificate type of Part 12 §7.8.4 this module has security
// policies for, RSA first.
var DefaultCertificateTypes = []*ua.NodeID{
	ua.NewNumericNodeID(0, id.RsaSha256ApplicationCertificateType),
	ua.NewNumericNodeID(0, id.EccNistP256ApplicationCertificateType),
	ua.NewNumericNodeID(0, id.EccNistP384ApplicationCertificateType),
	ua.NewNumericNodeID(0, id.EccBrainpoolP256r1ApplicationCertificateType),
	ua.NewNumericNodeID(0, id.EccBrainpoolP384r1ApplicationCertificateType),
	ua.NewNumericNodeID(0, id.EccCurve25519ApplicationCertificateType),
	ua.NewNumericNodeID(0, id.EccCurve448ApplicationCertificateType),
}

// Config configures a GDS.
type Config struct {
	// Store persists the state (nil: a new MemoryStore).
	Store Store

	// CertificateTypes are the certificate types the
	// DefaultApplicationGroup issues (nil: DefaultCertificateTypes). The
	// first one is used when a request names none.
	CertificateTypes []*ua.NodeID

	// Issuers are certificate authorities to use instead of generating
	// them: Issuer.Name selects the key type ("RSA", "NistP256",
	// "NistP384", "Curve25519", "Curve448"), Certificate and PrivateKey
	// are required, the rest is ignored. An issuer given here replaces the
	// one of the Store. With the same key, as that of a renewed certificate, it
	// keeps the revocations and goes on with the CRL number. With another key
	// it has none, and those of the replaced one stay in the Store, under a
	// name of their own, for when the key is configured again: the trust list
	// has the CAs in use only. A CA the GDS needs and neither Issuers nor the
	// Store have is generated and stored.
	Issuers []*Issuer

	// CAName is the common name of the CAs the GDS generates, followed by
	// the key type (default "go-opcua GDS CA").
	CAName string

	// CALifetime, CertificateLifetime and CRLLifetime are the validity of
	// a generated CA, of an issued certificate (at most until the CA
	// expires) and the time from one CRL to its NextUpdate. A CRL is
	// renewed when a trust list is read or written with less than half of
	// CRLLifetime left. The applications refuse each other once the CRLs
	// they have are past their NextUpdate (OPC 10000-4 §6.1.3 Table 100), so
	// they have to read their trust list again before
	// (gds.PullClient.ReadTrustList), or be pushed it.
	CALifetime          time.Duration
	CertificateLifetime time.Duration
	CRLLifetime         time.Duration

	// RevocationRetention is how long after it has expired the GDS knows that a
	// certificate is revoked (default 10 years), of the last 100000 of a CA that
	// expired. Their CRL lists them until it was on a regularly scheduled one
	// after they expired (RFC 5280 §3.3).
	RevocationRetention time.Duration

	// RSAKeySize is the size of the RSA keys of StartNewKeyPairRequest
	// (default 2048). A generated RSA CA has 3072 bits.
	RSAKeySize int

	// AutoApprove approves a certificate request when it is made if the
	// application has a certificate of the same certificate group and type
	// that carries everything the new one gets: its ApplicationUri, its
	// subject and each of its host names and IP addresses. That certificate
	// must have been issued by this GDS for a request that GDS.ApproveRequest
	// approved, or that AutoApprove approved this way
	// (IssuedCertificate.Approval), and be neither revoked nor expired. A
	// renewal is approved; any other request waits for GDS.ApproveRequest, as
	// by default, the first request of an application, one with a host name
	// that the application's DiscoveryUrls got since, and requests of a
	// CertificateAuthorityAdmin included. The DiscoveryUrls of the record
	// alone authorize nothing. Certificates issued before v1.50.0 do not
	// record their approval and authorize nothing either. FinishRequest
	// returns Bad_NothingToDo while a request waits.
	AutoApprove bool

	// RequestLifetime is how long a request that FinishRequest did not
	// complete is kept (default 24 h).
	RequestLifetime time.Duration

	// StoreWait is how long a change waits for another one that writes the
	// Store, which is called without a lock of the GDS (default 10 s,
	// DefaultStoreWait). After it the change fails with Bad_ServerTooBusy
	// ([ErrStoreBusy] from ApproveRequest) and changes nothing. A new CRL
	// or revocation is seen by readers while it is written, and taken back
	// when the write fails.
	StoreWait time.Duration

	// MaxRequests bounds the open requests of one application (default
	// 8), MaxApplications the registered applications (default 10000).
	MaxRequests     int
	MaxApplications int
	// MaxCertificates bounds the certificates of one application that have
	// not expired, revoked or not, with its open requests (default 64).
	// StartSigningRequest and StartNewKeyPairRequest beyond it are refused
	// with Bad_TooManyOperations.
	MaxCertificates int

	// SelfAdmin decides whether the application whose record is given may
	// manage itself (the ApplicationSelfAdmin privilege of Part 12 §6.2)
	// when it connects with cert, a certificate whose application URI is
	// that of the record but that the GDS did not issue — typically the
	// self-signed certificate of an application that asks for its first
	// certificate. nil allows only the certificates the GDS issued to the
	// application and did not revoke. It is not called for a certificate
	// the GDS issued to the application and revoked, or one that a CA of the
	// GDS revoked: those never manage the application. It is called with the lock of the GDS
	// held, which is released when it panics or ends the goroutine; the
	// call it was asked for then fails and changes nothing.
	SelfAdmin func(app *gds.ApplicationRecord, cert *x509.Certificate) bool

	// Now returns the current time (nil: time.Now).
	Now func() time.Time

	// Logger receives the log of the GDS (nil: slog.Default()).
	Logger *slog.Logger
}

// GDS is a Global Discovery Server (OPC UA Part 12 §6 and §7.9, the pull
// model): the Directory object, an instance of the CertificateDirectoryType,
// on a server.Server.
type GDS struct {
	srv   *server.Server
	cfg   Config
	ns    uint16
	store Store
	now   func() time.Time
	log   *callback.Logger
	types []uint32 // the certificate types of the DefaultApplicationGroup
	// groups are the certificate groups of the Directory: the
	// DefaultApplicationGroup, the DefaultHttpsGroup and the
	// DefaultUserTokenGroup.
	groups []*group
	// queryWork is the work of a query: maxQueryWork.
	queryWork int

	mu sync.Mutex
	// at is the time of the operation that holds mu, read from the clock
	// (Config.Now) before mu was taken (lock): the clock of the
	// application never runs under mu (callback isolation §4.2).
	at      time.Time
	apps    map[string]*Application
	byURI   map[string]string // ApplicationURI → ID
	legacy  map[string]string // ID → normal form of an ApplicationURI that is not
	reqs    map[string]*Request
	issuing map[string]bool // requests FinishRequest is issuing
	// done are the requests FinishRequest completed whose deletion from the
	// Store failed: pruneRequestsLocked deletes them again.
	done map[string]bool
	// gate is held by a change of the state, which writes the Store
	// without mu (lockChange, unlocked).
	gate    chan struct{}
	cas     map[string]*ca
	meta    *Meta
	closed  bool           // Close was called
	calls   sync.WaitGroup // the method calls in progress
	entered func()         // runs in a method call that begins, for the tests
	issued  func()         // runs when FinishRequest issued, before its change, for the tests
}

// group is a certificate group of the Directory (Part 12 §7.8.3).
type group struct {
	key       string // GroupApplication, GroupHTTPS or GroupUserToken
	node      uint32
	trustNode uint32
	typesNode uint32
	types     []uint32 // the certificate types it issues
	// issuers are the names of the CAs whose certificates and CRLs are in
	// its trust list.
	issuers []string
	trust   *server.TrustListObject
}

// errAttach wraps the errors of Attach.
var errAttach = errors.New("gdsserver")

// Attach makes srv a GDS: it imports the GDS information model (namespace
// gdsid.NamespaceURI, which it adds to srv) with the Directory object,
// loads the state from cfg.Store and serves the methods of the Directory
// and the TrustLists of its certificate groups. Call it once, before
// srv.Start.
//
// The GDS namespace gets the next free namespace index: 1 when Attach is
// the first to add a namespace to srv. The roles of Part 12 §6.2 are in
// that namespace; give them to sessions with server.WithRoleMapper, see
// GDS.DiscoveryAdminRole and GDS.CertificateAuthorityAdminRole.
//
// The methods need a session over a secured channel; srv should offer
// SignAndEncrypt endpoints and validate client certificates.
func Attach(srv *server.Server, cfg Config) (*GDS, error) {
	for _, ns := range srv.Namespaces() {
		if ns.Name() == gdsid.NamespaceURI {
			return nil, fmt.Errorf("%w: the server has the namespace %s already", errAttach, gdsid.NamespaceURI)
		}
	}
	g := &GDS{
		srv:     srv,
		cfg:     cfg,
		store:   cfg.Store,
		now:     cfg.Now,
		log:     callback.NewLogger(cfg.Logger),
		apps:    map[string]*Application{},
		byURI:   map[string]string{},
		legacy:  map[string]string{},
		reqs:    map[string]*Request{},
		issuing: map[string]bool{},
		done:    map[string]bool{},
		gate:    make(chan struct{}, 1),
		cas:     map[string]*ca{},

		queryWork: maxQueryWork,
	}
	if g.store == nil {
		g.store = NewMemoryStore()
	}
	if g.now == nil {
		g.now = time.Now
	}
	if g.log == nil {
		g.log = callback.DefaultLogger()
	}
	g.setDefaults()
	types := cfg.CertificateTypes
	if len(types) == 0 {
		types = DefaultCertificateTypes
	}
	for _, t := range types {
		if t == nil || t.Namespace() != 0 || certTypes[t.IntID()] == nil || certTypes[t.IntID()].issuer == "" {
			return nil, fmt.Errorf("%w: certificate type %v is not supported", errAttach, t)
		}
		if !slices.Contains(g.types, t.IntID()) {
			g.types = append(g.types, t.IntID())
		}
	}

	ctx := context.Background()
	if err := g.load(ctx); err != nil {
		return nil, err
	}
	g.makeGroups()

	g.ns = server.NewNodeNameSpace(srv, gdsid.NamespaceURI).ID()
	// The importer maps namespace 1 of the NodeSet, the GDS namespace, to
	// g.ns, and reads a BrowseName without a prefix ("Open") as a name in
	// namespace 0 (Part 6 §5.1.12).
	if err := srv.ImportNodeSetXML(schema.OpcUaGdsNodeSet2); err != nil {
		return nil, fmt.Errorf("%w: import the GDS information model: %w", errAttach, err)
	}
	if err := g.buildModel(); err != nil {
		return nil, err
	}
	return g, nil
}

func (g *GDS) setDefaults() {
	c := &g.cfg
	if c.CAName == "" {
		c.CAName = "go-opcua GDS CA"
	}
	if c.CALifetime <= 0 {
		c.CALifetime = DefaultCALifetime
	}
	if c.CertificateLifetime <= 0 {
		c.CertificateLifetime = DefaultCertificateLifetime
	}
	if c.CRLLifetime <= 0 {
		c.CRLLifetime = DefaultCRLLifetime
	}
	if c.RevocationRetention <= 0 {
		c.RevocationRetention = DefaultRevocationRetention
	}
	if c.RSAKeySize < 2048 {
		c.RSAKeySize = defaultRSABits
	}
	if c.RequestLifetime <= 0 {
		c.RequestLifetime = DefaultRequestLifetime
	}
	if c.StoreWait <= 0 {
		c.StoreWait = DefaultStoreWait
	}
	if c.MaxRequests <= 0 {
		c.MaxRequests = DefaultMaxRequests
	}
	if c.MaxApplications <= 0 {
		c.MaxApplications = DefaultMaxApplications
	}
	if c.MaxCertificates <= 0 {
		c.MaxCertificates = DefaultMaxCertificates
	}
}

// load reads the state of the store and prepares the CAs.
func (g *GDS) load(ctx context.Context) error {
	st, err := g.store.Load(ctx)
	if err != nil {
		return fmt.Errorf("%w: load the store: %w", errAttach, err)
	}
	for _, a := range st.Applications {
		if a == nil || a.Record == nil || a.ID == "" {
			continue
		}
		g.indexLocked(a)
		if !isNormal(a.Record.ApplicationURI) {
			g.log.Warn("gds: an application whose ApplicationUri is not in its normal form gets no certificate: unregister it",
				"application_uri", a.Record.ApplicationURI, "application_id", a.ID)
		}
	}
	for _, r := range st.Requests {
		if r == nil || r.ID == "" {
			continue
		}
		if r.State == RequestApproved && (!r.Approval.authorizes() || r.ApplicationURI == "") {
			// Approved by a version that did not record how, or what: it
			// waits for an administrator.
			r.State, r.Approval = RequestPending, ApprovalNone
			g.log.Warn("gds: an approved certificate request of an earlier version waits for approval again",
				"application_id", r.ApplicationID, "request_id", r.ID)
		}
		if len(r.ClientCertificateHash) == 0 {
			// Part 12 §7.9.5: FinishRequest needs the client certificate of
			// the request, which an earlier version did not record.
			g.log.Warn("gds: a certificate request of an earlier version records no client certificate: FinishRequest refuses it",
				"application_id", r.ApplicationID, "request_id", r.ID)
		}
		if g.completed(r) {
			// FinishRequest issued its certificate, and the deletion of
			// the request failed: it is deleted again.
			g.done[r.ID] = true
			continue
		}
		g.reqs[r.ID] = r
	}
	g.meta = st.Meta
	if g.meta == nil {
		g.meta = &Meta{NextRecordID: 1, CounterResetTime: g.now().UTC()}
		if err := g.store.PutMeta(ctx, g.meta); err != nil {
			return fmt.Errorf("%w: store: %w", errAttach, err)
		}
	}
	stored := map[string]*Issuer{}
	for _, i := range st.Issuers {
		if i != nil {
			stored[i.Name] = i
		}
	}
	use, replaced := maps.Clone(stored), map[string]*Issuer{}
	for _, i := range g.cfg.Issuers {
		if i == nil {
			continue
		}
		rec := &Issuer{Name: i.Name, Certificate: slices.Clone(i.Certificate), PrivateKey: slices.Clone(i.PrivateKey)}
		key, old := issuerKey(i), stored[i.Name]
		delete(replaced, i.Name)
		switch {
		case old == nil:
		case key != "" && key == issuerKey(old):
			rec.carry(old)
		default:
			replaced[i.Name] = old
			// The key may have been used before.
			if past := stored[retiredName(i.Name, key)]; past != nil {
				rec.carry(past)
			}
		}
		use[i.Name] = rec
	}
	for _, t := range g.types {
		name := certTypes[t].issuer
		if g.cas[name] != nil {
			continue
		}
		rec := use[name]
		if rec == nil {
			if rec, err = newCA(name, g.cfg.CAName+" "+name, g.now(), g.cfg.CALifetime, defaultCARSABits); err != nil {
				return fmt.Errorf("%w: create the %s CA: %w", errAttach, name, err)
			}
		}
		c, err := loadCA(rec)
		if err != nil {
			return fmt.Errorf("%w: %w", errAttach, err)
		}
		c.complete(g.apps)
		if c.crl == nil || !bytes.Equal(c.crl.RawIssuer, c.cert.RawSubject) {
			if err := c.makeCRL(g.now(), g.cfg.CRLLifetime, false); err != nil {
				return fmt.Errorf("%w: the CRL of the %s CA: %w", errAttach, name, err)
			}
		}
		if old := replaced[name]; old != nil {
			if err := g.retire(ctx, old); err != nil {
				return fmt.Errorf("%w: store: %w", errAttach, err)
			}
		}
		if err := g.store.PutIssuer(ctx, rec); err != nil {
			return fmt.Errorf("%w: store: %w", errAttach, err)
		}
		c.index()
		g.cas[name] = c
	}
	return nil
}

// retire stores the revocations and the CRL number of a CA that another one
// replaces under a name of their own, without the private key: they go on when a
// later configuration has the key again.
func (g *GDS) retire(ctx context.Context, old *Issuer) error {
	key := issuerKey(old)
	if key == "" {
		g.log.Warn("gds: the certificate of a replaced issuer cannot be read", "issuer", old.Name)
		return nil
	}
	old = cloneIssuer(old)
	old.Name, old.PrivateKey = retiredName(old.Name, key), nil
	return g.store.PutIssuer(ctx, old)
}

// concurrentMethods are the Methods that change nothing and may take longer: the
// requests of the other sessions do not wait for them.
var concurrentMethods = map[uint32]bool{
	gdsid.DirectoryQueryApplications: true,
	gdsid.DirectoryQueryServers:      true,
}

// buildModel serves the methods and properties of the Directory object.
func (g *GDS) buildModel() error {
	dir := g.node(gdsid.Directory)
	// The Directory reports the audit events of its methods (audit): "The
	// EventNotifier Attribute of those Nodes identifies if the Node allows
	// subscribing to Events" (Part 3 §4.7.1).
	_ = g.srv.Node(dir).SetAttribute(ua.AttributeIDEventNotifier, server.DataValueFromValue(byte(ua.EventNotifierTypeSubscribeToEvents)))
	type method struct {
		id uint32
		h  func(context.Context, *caller, []*ua.Variant) ([]*ua.Variant, ua.StatusCode)
	}
	for _, m := range []method{
		{gdsid.DirectoryFindApplications, g.findApplications},
		{gdsid.DirectoryRegisterApplication, g.registerApplication},
		{gdsid.DirectoryUpdateApplication, g.updateApplication},
		{gdsid.DirectoryUnregisterApplication, g.unregisterApplication},
		{gdsid.DirectoryGetApplication, g.getApplication},
		{gdsid.DirectoryQueryApplications, g.queryApplications},
		{gdsid.DirectoryQueryServers, g.queryServers},
		{gdsid.DirectoryStartSigningRequest, g.startSigningRequest},
		{gdsid.DirectoryStartNewKeyPairRequest, g.startNewKeyPairRequest},
		{gdsid.DirectoryFinishRequest, g.finishRequest},
		{gdsid.DirectoryRevokeCertificate, g.revokeCertificate},
		{gdsid.DirectoryGetCertificateGroups, g.getCertificateGroups},
		{gdsid.DirectoryGetCertificates, g.getCertificates},
		{gdsid.DirectoryGetTrustList, g.getTrustList},
		{gdsid.DirectoryGetCertificateStatus, g.getCertificateStatus},
		{gdsid.DirectoryCheckRevocationStatus, g.checkRevocationStatus},
	} {
		mid, h := m.id, m.h
		// The Methods that change the directory are called with the lock
		// of the requests, as those of the modules of the server.
		register := func(object, method *ua.NodeID, h server.MethodHandler) {
			modulemethod.Register(g.srv, object, method, h)
		}
		if concurrentMethods[mid] {
			register = g.srv.RegisterMethod
		}
		register(dir, g.node(mid), func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			if !g.enter() {
				return nil, ua.StatusBadShutdown
			}
			defer g.calls.Done()
			c, sc := g.identify(ctx)
			if sc != ua.StatusOK {
				return nil, sc
			}
			out, sc := []*ua.Variant(nil), g.mayCall(c, mid)
			if sc == ua.StatusOK {
				out, sc = h(ctx, c, args)
			}
			g.audit(ctx, c, mid, args, out, sc)
			return out, sc
		})
		if selfMethods[mid] {
			g.srv.SetCallPrivilege(dir, g.node(mid), func(_ context.Context, mc *server.MethodCaller) bool { return g.isSelf(mc) })
		}
		if _, ok := auditMethods[mid]; ok {
			g.srv.AuditRefusedCalls(dir, g.node(mid), func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant, sc ua.StatusCode) {
				g.auditRefused(ctx, mid, args, sc)
			})
		}
	}

	for _, gr := range g.groups {
		if n := g.srv.Node(g.node(gr.typesNode)); n != nil {
			types := make([]*ua.NodeID, len(gr.types))
			for i, t := range gr.types {
				types[i] = ua.NewNumericNodeID(0, t)
			}
			dv := server.DataValueFromValue(types)
			n.SetValueFunc(func() *ua.DataValue { return dv })
		}
		var purpose *ua.NodeID
		if gr.key == GroupApplication {
			purpose = ua.NewNumericNodeID(0, id.ApplicationCertificateType)
		}
		tl, err := g.srv.ServeTrustList(g.node(gr.trustNode), server.TrustListConfig{
			Purpose:   purpose,
			Load:      func() *ua.TrustListDataType { return g.trustListOf(gr) },
			Authorize: g.authorizeTrustList,
			Update: func(ctx context.Context, _ *server.MethodCaller, tl *ua.TrustListDataType) ua.StatusCode {
				return g.updateTrustList(ctx, gr, tl)
			},
		})
		if err != nil {
			return fmt.Errorf("%w: %w", errAttach, err)
		}
		gr.trust = tl
	}
	return nil
}

// enter counts a method call in, unless the GDS is closed.
func (g *GDS) enter() bool {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return false
	}
	g.calls.Add(1)
	entered := g.entered
	g.mu.Unlock()
	if entered != nil {
		entered()
	}
	return true
}

// Close stops the GDS: its methods return Bad_ShutDown from then on, and
// Close returns when the calls in progress completed. The GDS then no
// longer writes to its Store, which another GDS may take over. Close the
// server separately.
func (g *GDS) Close() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	g.calls.Wait()
}

// node returns the NodeId of a node of the GDS namespace.
func (g *GDS) node(i uint32) *ua.NodeID { return ua.NewNumericNodeID(g.ns, i) }

// Namespace returns the namespace index of the GDS information model on
// the server.
func (g *GDS) Namespace() uint16 { return g.ns }

// DiscoveryAdminRole returns the NodeId of the DiscoveryAdmin role of Part
// 12 §6.2: a session with it may register, update and unregister
// applications.
func (g *GDS) DiscoveryAdminRole() *ua.NodeID { return g.node(gdsid.WellKnownRoleDiscoveryAdmin) }

// CertificateAuthorityAdminRole returns the NodeId of the
// CertificateAuthorityAdmin role of Part 12 §7.2: a session with it may
// request, revoke and read the certificates of every application and
// change the trust list.
func (g *GDS) CertificateAuthorityAdminRole() *ua.NodeID {
	return g.node(gdsid.WellKnownRoleCertificateAuthorityAdmin)
}

// DefaultApplicationGroup returns the NodeId of the DefaultApplicationGroup
// of the Directory.
func (g *GDS) DefaultApplicationGroup() *ua.NodeID {
	return g.node(gdsid.DirectoryCertificateGroupsDefaultApplicationGroup)
}

// DefaultHTTPSGroup returns the NodeId of the DefaultHttpsGroup of the
// Directory: it issues HttpsCertificateType certificates to servers.
func (g *GDS) DefaultHTTPSGroup() *ua.NodeID {
	return g.node(gdsid.DirectoryCertificateGroupsDefaultHTTPSGroup)
}

// DefaultUserTokenGroup returns the NodeId of the DefaultUserTokenGroup of
// the Directory: its trust list holds the issuers of user certificates.
func (g *GDS) DefaultUserTokenGroup() *ua.NodeID {
	return g.node(gdsid.DirectoryCertificateGroupsDefaultUserTokenGroup)
}

// GroupTrustList returns the trust list of a certificate group (by its
// NodeId; nil for the DefaultApplicationGroup), nil for an unknown group.
func (g *GDS) GroupTrustList(group *ua.NodeID) *ua.TrustListDataType {
	gr := g.groupOf(group)
	if gr == nil {
		return nil
	}
	return g.trustListOf(gr)
}

// IssuerCertificates returns the certificates of the CAs of the GDS (DER).
func (g *GDS) IssuerCertificates() [][]byte {
	g.lock()
	defer g.mu.Unlock()
	var out [][]byte
	for _, name := range g.caNamesLocked() {
		out = append(out, slices.Clone(g.cas[name].rec.Certificate))
	}
	return out
}

// caNamesLocked returns the names of the CAs, sorted.
func (g *GDS) caNamesLocked() []string {
	names := make([]string, 0, len(g.cas))
	for n := range g.cas {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// TrustList returns the trust list of the DefaultApplicationGroup: the
// certificates and CRLs of the CAs of the GDS and what a
// CertificateAuthorityAdmin added.
func (g *GDS) TrustList() *ua.TrustListDataType { return g.trustList() }

// trustList builds the trust list. A CRL whose NextUpdate is near is
// renewed first.
func (g *GDS) trustList() *ua.TrustListDataType {
	g.lock()
	defer g.mu.Unlock()
	g.refreshCRLsLocked(context.Background())
	return g.trustListLocked()
}

func (g *GDS) trustListLocked() *ua.TrustListDataType {
	return g.groupTrustListLocked(g.groups[0])
}

// trustListOf builds the trust list of a group.
func (g *GDS) trustListOf(gr *group) *ua.TrustListDataType {
	g.lock()
	defer g.mu.Unlock()
	g.refreshCRLsLocked(context.Background())
	return g.groupTrustListLocked(gr)
}

// groupTrustListLocked builds the trust list of a group: the certificates
// and CRLs of its CAs, then what a CertificateAuthorityAdmin added.
func (g *GDS) groupTrustListLocked(gr *group) *ua.TrustListDataType {
	tl := &ua.TrustListDataType{SpecifiedLists: uint32(ua.TrustListMasksAll)}
	for _, name := range gr.issuers {
		c := g.cas[name]
		tl.TrustedCertificates = append(tl.TrustedCertificates, slices.Clone(c.rec.Certificate))
		tl.TrustedCrls = append(tl.TrustedCrls, slices.Clone(c.rec.CRL))
	}
	if extra := g.extraTrustLocked(gr); extra != nil {
		add := func(dst *[][]byte, src [][]byte) {
			for _, x := range src {
				if !slices.ContainsFunc(*dst, func(y []byte) bool { return bytes.Equal(x, y) }) {
					*dst = append(*dst, slices.Clone(x))
				}
			}
		}
		add(&tl.TrustedCertificates, extra.TrustedCertificates)
		add(&tl.TrustedCrls, extra.TrustedCrls)
		add(&tl.IssuerCertificates, extra.IssuerCertificates)
		add(&tl.IssuerCrls, extra.IssuerCrls)
	}
	return tl
}

// refreshCRLsLocked renews the CRLs that are due: with less than half of
// CRLLifetime left, for example.
func (g *GDS) refreshCRLsLocked(ctx context.Context) {
	if g.closed {
		return
	}
	// ctx is that of the request of the read, whose lock the write of the
	// Store releases; the TrustList objects and GroupTrustList read
	// without it (context.Background()).
	now := g.at
	changed := false
	// The renewal is a change (lockChange): it is left for a later call
	// while another change holds the gate.
	held := false
	defer func() {
		if held {
			<-g.gate
		}
	}()
	for _, name := range g.caNamesLocked() {
		c := g.cas[name]
		due, scheduled := c.due(now, g.cfg.CRLLifetime)
		if !due {
			continue
		}
		if !held && !g.tryGateLocked() {
			return
		}
		held = true
		if err := g.newCRLLocked(ctx, c, scheduled); err != nil {
			g.log.Warn("gds: renewing the CRL failed", "issuer", name, "error", err)
			continue
		}
		changed = true
	}
	if changed {
		g.trustChanged()
	}
}

// newCRLLocked signs a new CRL of the CA, with more revoked certificates, and
// stores it.
func (g *GDS) newCRLLocked(ctx context.Context, c *ca, scheduled bool, add ...*RevokedCertificate) error {
	oldRec, oldCRL := c.rec, c.crl
	c.rec = cloneIssuer(oldRec)
	c.rec.Revoked = append(c.rec.Revoked, add...)
	now := g.at
	err := c.makeCRL(now, g.cfg.CRLLifetime, scheduled)
	if err == nil {
		c.forget(now.Add(-g.cfg.RevocationRetention), maxHistory)
		err = g.unlocked(ctx, func(ctx context.Context) error { return g.store.PutIssuer(ctx, c.rec) })
	}
	if err != nil {
		c.rec, c.crl = oldRec, oldCRL
		return err
	}
	c.index()
	return nil
}

// updateTrustList is the Update of the TrustList object of a group: the
// certificates and CRLs besides those of the CAs are kept in the Meta.
func (g *GDS) updateTrustList(ctx context.Context, gr *group, tl *ua.TrustListDataType) ua.StatusCode {
	if sc := g.lockChange(ctx); sc != ua.StatusOK {
		return sc
	}
	defer g.unlockChange()
	if g.closed {
		return ua.StatusBadShutdown
	}
	own := map[string]bool{}
	for _, c := range g.cas {
		own[string(c.rec.Certificate)] = true
		own[string(c.rec.CRL)] = true
	}
	keep := func(xs [][]byte) [][]byte {
		var out [][]byte
		for _, x := range xs {
			if !own[string(x)] {
				out = append(out, slices.Clone(x))
			}
		}
		return out
	}
	meta := cloneMeta(g.meta)
	extra := &ua.TrustListDataType{
		SpecifiedLists:      uint32(ua.TrustListMasksAll),
		TrustedCertificates: keep(tl.TrustedCertificates),
		TrustedCrls:         keep(tl.TrustedCrls),
		IssuerCertificates:  keep(tl.IssuerCertificates),
		IssuerCrls:          keep(tl.IssuerCrls),
	}
	if gr.key == GroupApplication {
		meta.TrustList = extra
	} else {
		if meta.GroupTrustLists == nil {
			meta.GroupTrustLists = map[string]*ua.TrustListDataType{}
		}
		meta.GroupTrustLists[gr.key] = extra
	}
	if err := g.unlocked(ctx, func(ctx context.Context) error { return g.store.PutMeta(ctx, meta) }); err != nil {
		g.log.Warn("gds: storing the trust list failed", "error", err)
		return ua.StatusBadInternalError
	}
	g.meta = meta
	return ua.StatusOK
}

// guidOf returns the GUID of a NodeId of the GDS namespace, "" for any
// other NodeId.
func (g *GDS) guidOf(n *ua.NodeID) string {
	if n == nil || n.Namespace() != g.ns || n.Type() != ua.NodeIDTypeGUID {
		return ""
	}
	return strings.ToLower(n.StringID())
}

// guidNode returns the NodeId of an application or request.
func (g *GDS) guidNode(guid string) *ua.NodeID { return ua.NewGUIDNodeID(g.ns, guid) }
