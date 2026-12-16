// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/brainpool"
	"github.com/cloudflare/circl/sign/ed448"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
	"github.com/otfabric/go-opcua/uapolicy"
)

// minCSRNonce is the least entropy a client gives CreateSigningRequest
// when the key is regenerated (Part 12 §7.10.10).
const minCSRNonce = 32

// The certificate types of application instance certificates (Part 12
// §7.8.4), the most specific first: certTypeOf picks the first that fits.
var certTypePolicies = []struct {
	certType uint32
	policy   string
}{
	{id.EccNistP384ApplicationCertificateType, ua.SecurityPolicyURIECCNistP384},
	{id.EccNistP256ApplicationCertificateType, ua.SecurityPolicyURIECCNistP256},
	{id.EccBrainpoolP384r1ApplicationCertificateType, ua.SecurityPolicyURIECCBrainpoolP384r1},
	{id.EccBrainpoolP256r1ApplicationCertificateType, ua.SecurityPolicyURIECCBrainpoolP256r1},
	{id.EccCurve25519ApplicationCertificateType, ua.SecurityPolicyURIECCCurve25519},
	{id.EccCurve448ApplicationCertificateType, ua.SecurityPolicyURIECCCurve448},
}

// certTypeOf returns the certificate type of an application instance
// certificate: RsaSha256ApplicationCertificateType for an RSA key of at
// least 2048 bits (RsaMinApplicationCertificateType below), else the ECC
// type of its curve.
func certTypeOf(cert []byte) (uint32, bool) {
	pub, err := uapolicy.CertificatePublicKey(cert)
	if err != nil {
		return 0, false
	}
	if k, ok := pub.(*rsa.PublicKey); ok {
		if k.N.BitLen() < 2048 {
			return id.RsaMinApplicationCertificateType, true
		}
		return id.RsaSha256ApplicationCertificateType, true
	}
	for _, t := range certTypePolicies {
		if uapolicy.CheckPublicKey(t.policy, pub) == nil {
			return t.certType, true
		}
	}
	return 0, false
}

func isRSAType(t uint32) bool {
	return t == id.RsaMinApplicationCertificateType || t == id.RsaSha256ApplicationCertificateType
}

// typeMatches reports whether a certificate of type have serves the
// requested certificate type: the type itself, an abstract supertype, or
// the other RSA type.
func typeMatches(want, have uint32) bool {
	switch {
	case want == have, want == 0, want == id.ApplicationCertificateType, want == id.CertificateType:
		return true
	case isRSAType(want):
		return isRSAType(have)
	case want == id.EccApplicationCertificateType:
		return !isRSAType(have)
	}
	return false
}

// httpsTypeMatches reports whether a certificate type requested for the
// DefaultHttpsGroup is the one of its certificate (HttpsCertificateType)
// or a supertype of it.
func httpsTypeMatches(want uint32) bool {
	switch want {
	case 0, id.CertificateType, id.HTTPSCertificateType, id.TLSCertificateType, id.TLSServerCertificateType:
		return true
	}
	return false
}

// certificateTypes returns the CertificateTypes of the
// DefaultApplicationGroup: the types of the server's certificates.
func (s *serverConfig) certificateTypes() []*ua.NodeID {
	var out []*ua.NodeID
	for _, x := range s.identityCerts() {
		if t, ok := certTypeOf(x.certificate); ok && !slices.ContainsFunc(out, func(n *ua.NodeID) bool { return n.IntID() == t }) {
			out = append(out, ua.NewNumericNodeID(0, t))
		}
	}
	return out
}

// groupTypes returns the CertificateTypes of a group: for the
// DefaultApplicationGroup the types of the server's certificates and those
// it started with.
func (m *pushManager) groupTypes(g *certGroup) []*ua.NodeID {
	switch {
	case g.kind == groupApplication:
		out := m.s.cfg.certificateTypes()
		for _, t := range m.appTypes {
			if !slices.ContainsFunc(out, func(n *ua.NodeID) bool { return n.IntID() == t }) {
				out = append(out, ua.NewNumericNodeID(0, t))
			}
		}
		return out
	case g.kind == groupHTTPS:
		return []*ua.NodeID{ua.NewNumericNodeID(0, id.HTTPSCertificateType)}
	case g.custom != nil:
		out := []*ua.NodeID{}
		for _, t := range g.custom.types {
			out = append(out, ua.NewNumericNodeID(0, t))
		}
		return out
	}
	return []*ua.NodeID{}
}

// groupCerts returns the certificates of a group with their types.
func (m *pushManager) groupCerts(g *certGroup) ([]uint32, []groupCert) {
	var types []uint32
	var out []groupCert
	switch {
	case g.kind == groupApplication:
		for _, x := range m.s.cfg.identityCerts() {
			if t, ok := certTypeOf(x.certificate); ok {
				types = append(types, t)
				out = append(out, groupCert{cert: x.certificate, key: x.key})
			}
		}
	case g.kind == groupHTTPS:
		if x := m.https.Load(); x != nil {
			types = append(types, id.HTTPSCertificateType)
			out = append(out, groupCert{cert: x.cert, issuers: x.issuers, key: x.key})
		}
	case g.custom != nil:
		for _, t := range g.custom.types {
			if x, ok := g.custom.get(t); ok {
				types = append(types, t)
				out = append(out, x)
			}
		}
	}
	return types, out
}

// hasCertificates reports whether a group has certificate types, which
// the DefaultUserTokenGroup, a trust list only, has not.
func (m *pushManager) hasCertificates(g *certGroup) bool {
	return g.kind == groupApplication || g.kind == groupHTTPS || g.custom != nil && len(g.custom.types) > 0
}

// slot returns the certificate of a group for a requested type (0: the
// first) with its concrete type; the certificate is empty where the group
// has a type but no certificate of it. It reports false if the group has
// no such type.
func (m *pushManager) slot(g *certGroup, want uint32) (groupCert, uint32, bool) {
	switch {
	case g.kind == groupApplication:
		for _, x := range m.s.cfg.identityCerts() {
			if t, ok := certTypeOf(x.certificate); ok && typeMatches(want, t) {
				return groupCert{cert: x.certificate, key: x.key}, t, true
			}
		}
		// A type whose certificate DeleteCertificate removed.
		for _, t := range m.appTypes {
			if typeMatches(want, t) {
				return groupCert{}, t, true
			}
		}
	case g.kind == groupHTTPS:
		if httpsTypeMatches(want) {
			var cur groupCert
			if x := m.https.Load(); x != nil {
				cur = groupCert{cert: x.cert, issuers: x.issuers, key: x.key}
			}
			return cur, id.HTTPSCertificateType, true
		}
	case g.custom != nil:
		// The type itself first, then a type it is a supertype of.
		for _, exact := range []bool{true, false} {
			for _, t := range g.custom.types {
				if exact && want == t || !exact && groupTypeMatches(want, t) {
					x, _ := g.custom.get(t)
					return x, t, true
				}
			}
		}
	}
	// The DefaultUserTokenGroup has a trust list only.
	return groupCert{}, 0, false
}

// certOfType returns the certificate of the CertificateGroupId gid (null
// is the DefaultApplicationGroup) and the CertificateTypeId typ with its
// concrete type. The certificate of a type the group has no certificate of
// is empty. Another CertificateGroupId or CertificateTypeId of a call of method
// is Bad_InvalidArgument.
func (m *pushManager) certOfType(ctx context.Context, method *uamethod.Method, gid, typ *ua.NodeID) (*certGroup, groupCert, uint32, ua.StatusCode) {
	refuse := func(argument string) (*certGroup, groupCert, uint32, ua.StatusCode) {
		return nil, groupCert{}, 0, methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, method, argument)
	}
	g, ok := m.group(gid)
	if !ok {
		return refuse("CertificateGroupId")
	}
	var want uint32
	if !isNullNodeID(typ) {
		if typ.Namespace() != 0 || !isNumericNodeID(typ) {
			return refuse("CertificateTypeId")
		}
		want = typ.IntID()
	}
	cur, t, ok := m.slot(g, want)
	if !ok {
		return refuse("CertificateTypeId")
	}
	return g, cur, t, ua.StatusOK
}

func isNumericNodeID(n *ua.NodeID) bool {
	switch n.Type() {
	case ua.NodeIDTypeTwoByte, ua.NodeIDTypeFourByte, ua.NodeIDTypeNumeric:
		return true
	case ua.NodeIDTypeString, ua.NodeIDTypeGUID, ua.NodeIDTypeByteString:
		return false
	}
	return false
}

func isNullNodeID(n *ua.NodeID) bool {
	return n == nil || isNumericNodeID(n) && n.Namespace() == 0 && n.IntID() == 0
}

// checkNewCert checks a certificate of a type: the key the type can use and,
// for an application instance certificate, the ApplicationUri, otherwise the
// validity period. That of an application instance certificate is a
// suppressible error, which UpdateCertificate ignores (Part 12 §7.10.5).
func (m *pushManager) checkNewCert(certType uint32, der []byte) (*x509.Certificate, ua.StatusCode) {
	cert, err := uapolicy.ParseCertificate(der)
	if err != nil || !bytes.Equal(cert.Raw, der) {
		return nil, ua.StatusBadCertificateInvalid
	}
	if !certFitsType(certType, cert, der) {
		return nil, ua.StatusBadCertificateInvalid
	}
	if uri := m.s.cfg.applicationURI; isAppType(certType) && uri != "" && (len(cert.URIs) == 0 || cert.URIs[0].String() != uri) {
		return nil, ua.StatusBadCertificateURIInvalid
	}
	if now := time.Now(); now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		if !isAppType(certType) {
			return nil, ua.StatusBadCertificateTimeInvalid
		}
		m.logger().Warn("push management: the new certificate is not valid now", "not_before", cert.NotBefore, "not_after", cert.NotAfter)
	}
	return cert, ua.StatusOK
}

// updateCertificate is UpdateCertificate (Part 12 §7.10.5): a new
// certificate of a group and, if the server did not make the key, its private
// key (PEM or PFX): "The PrivateKey is invalid or the format is not
// supported" is Bad_NotSupported. It replaces the certificate of the type for
// new channels or TLS connections when the changes are applied.
//
// An application instance certificate is validated with the trust list of the
// group, that of the transaction if it has one, and its IssuerCertificates
// are not looked at: "this list is redundant because the IssuerCertificates
// are already required to be in the associated TrustList, therefore the
// Server shall ignore this list". Another certificate, whose validation rules
// Part 12 does not define, has to be issued by one of the issuers if there
// are any.
func (m *pushManager) updateCertificate(ctx context.Context, c *MethodCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.ServerConfigurationTypeUpdateCertificateInput](ctx, uamethod.ServerConfigurationTypeUpdateCertificate, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	g, cur, certType, sc := m.certOfType(ctx, uamethod.ServerConfigurationTypeUpdateCertificate, in.CertificateGroupID, in.CertificateTypeID)
	if sc != ua.StatusOK {
		return nil, sc
	}
	der, issuers, format, keyData := in.Certificate, in.IssuerCertificates, in.PrivateKeyFormat, in.PrivateKey
	report := pushReportOf(ctx)
	cert, sc := m.checkNewCert(certType, der)
	if sc != ua.StatusOK {
		report.checked(der, certCheck{err: sc})
		return nil, sc
	}
	if isAppType(certType) {
		issuers = nil
	} else if sc := checkIssuers(cert, issuers); sc != ua.StatusOK {
		return nil, sc
	}

	key := certKey{g.kind, certType}
	var priv crypto.Signer
	switch strings.ToUpper(format) {
	case "":
		if len(keyData) > 0 {
			return nil, ua.StatusBadNotSupported
		}
	case "PEM":
		k, err := uapolicy.ParsePrivateKey(keyData)
		if err != nil {
			return nil, ua.StatusBadNotSupported
		}
		priv = k
	case "PFX":
		var password string
		if f := m.cfg.PFXPassword; f != nil {
			p, err := f(ctx, g.nodeID(), ua.NewNumericNodeID(0, certType))
			if err != nil {
				m.logger().Warn("push management: no PFX password", "error", err)
				return nil, ua.StatusBadSecurityChecksFailed
			}
			password = p
		}
		k, _, err := uapolicy.ParsePFX(keyData, password)
		if err != nil {
			m.logger().Info("push management: PFX private key rejected", "error", err)
			return nil, ua.StatusBadNotSupported
		}
		priv = k
	default:
		return nil, ua.StatusBadNotSupported
	}

	// The keys are compared with the certificate without the lock: a key
	// of the application (crypto.Signer) is application code. A key and
	// the certificate it matches are a pair whatever a CreateSigningRequest
	// does meanwhile.
	if priv == nil {
		// The key of the last CreateSigningRequest that regenerated it, or
		// the key the server has.
		m.mu.Lock()
		csr := m.csrKeys[key]
		m.mu.Unlock()
		for _, k := range []crypto.Signer{csr, cur.key} {
			if k != nil && uapolicy.KeyMatchesCertificate(k, der) {
				priv = k
				break
			}
		}
	}
	if priv == nil || !uapolicy.KeyMatchesCertificate(priv, der) {
		return nil, ua.StatusBadSecurityChecksFailed
	}
	m.mu.Lock()
	defer m.unlock()
	if _, isRSA := priv.(*rsa.PrivateKey); isRSAType(certType) && !isRSA {
		return nil, ua.StatusBadSecurityChecksFailed
	}
	p := &pendingCert{key: key, old: cur.cert, cert: slices.Clone(der), issuers: issuers, priv: priv}
	if isAppType(certType) {
		p.leaf, p.trust = cert, m.baseTrustLocked(g, c.SessionID)
		check := p.trust.verifyOwn(cert)
		report.checked(der, check)
		if check.err != nil {
			m.logger().Info("push management: certificate rejected", "error", check.err)
			return nil, check.status()
		}
	}
	required, sc := m.addCertLocked(ctx, c.SessionID, g, p)
	if sc != ua.StatusOK {
		return nil, sc
	}
	out := uamethod.ServerConfigurationTypeUpdateCertificateOutput{ApplyChangesRequired: required}
	return out.Pack(), ua.StatusOK
}

// checkIssuers checks the IssuerCertificates of a certificate that is no
// application instance certificate.
func checkIssuers(cert *x509.Certificate, issuers [][]byte) ua.StatusCode {
	var parsed []*x509.Certificate
	for _, b := range issuers {
		ic, err := uapolicy.ParseCertificate(b)
		if err != nil || !bytes.Equal(ic.Raw, b) {
			return ua.StatusBadCertificateInvalid
		}
		parsed = append(parsed, ic)
	}
	if !issuedByOneOf(cert, parsed) {
		return ua.StatusBadSecurityChecksFailed
	}
	return ua.StatusOK
}

// issuedByOneOf reports whether cert is self-signed or signed by one of the
// issuers. Without issuers any certificate passes: its CA may be known to
// the clients only.
func issuedByOneOf(cert *x509.Certificate, issuers []*x509.Certificate) bool {
	if len(issuers) == 0 || uapolicy.IsSelfSigned(cert) {
		return true
	}
	for _, ic := range issuers {
		if !bytes.Equal(ic.RawSubject, cert.RawIssuer) {
			continue
		}
		// A signature crypto/x509 cannot check (Ed448) is not held against
		// the certificate.
		err := cert.CheckSignatureFrom(ic)
		if err == nil || errors.Is(err, x509.ErrUnsupportedAlgorithm) {
			return true
		}
	}
	return false
}

// createSigningRequest is CreateSigningRequest (Part 12 §7.10.10): a PKCS #10
// certificate request for the certificate of the group and type, with the
// key the server has or a new one (RegeneratePrivateKey), which
// UpdateCertificate then takes with the certificate issued for it. RSA,
// ECDSA (NIST and Brainpool), Ed25519 and Ed448 keys are supported.
func (m *pushManager) createSigningRequest(ctx context.Context, _ *MethodCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.ServerConfigurationTypeCreateSigningRequestInput](ctx, uamethod.ServerConfigurationTypeCreateSigningRequest, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	g, cur, certType, sc := m.certOfType(ctx, uamethod.ServerConfigurationTypeCreateSigningRequest, in.CertificateGroupID, in.CertificateTypeID)
	if sc != ua.StatusOK {
		return nil, sc
	}
	subject, regenerate, nonce := in.SubjectName, in.RegeneratePrivateKey, in.Nonce
	refuse := func(arguments ...string) ua.StatusCode {
		return methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, uamethod.ServerConfigurationTypeCreateSigningRequest, arguments...)
	}
	tmpl := &x509.CertificateRequest{}
	if cur.cert != nil {
		curCert, err := uapolicy.ParseCertificate(cur.cert)
		if err != nil {
			return nil, ua.StatusBadInternalError
		}
		tmpl.Subject, tmpl.DNSNames, tmpl.IPAddresses, tmpl.URIs = curCert.Subject, curCert.DNSNames, curCert.IPAddresses, curCert.URIs
	} else if subject == "" || !regenerate {
		// A group without a certificate of the type has neither a subject
		// nor a key to sign the request with.
		var bad []string
		if subject == "" {
			bad = append(bad, "SubjectName")
		}
		if !regenerate {
			bad = append(bad, "RegeneratePrivateKey")
		}
		return nil, refuse(bad...)
	} else if uri := m.s.cfg.applicationURI; isAppType(certType) && uri != "" {
		// The ApplicationUri an application instance certificate needs.
		u, err := url.Parse(uri)
		if err != nil {
			return nil, ua.StatusBadInternalError
		}
		tmpl.URIs = []*url.URL{u}
	}
	if subject != "" {
		name, err := parseSubjectName(subject)
		if err != nil {
			return nil, refuse("SubjectName")
		}
		tmpl.Subject = name
	}
	key := cur.key
	if regenerate {
		if len(nonce) < minCSRNonce {
			return nil, refuse("Nonce")
		}
		var err error
		if key, err = generateKey(certType, cur.key, 0); err != nil {
			return nil, ua.StatusBadNotSupported
		}
	}
	csr, err := uapolicy.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		m.logger().Warn("push management: creating the signing request failed", "error", err)
		return nil, ua.StatusBadInternalError
	}
	if regenerate {
		m.mu.Lock()
		// Not while a change is written: it may take the key that is
		// replaced.
		busy := m.busyLocked()
		if busy == ua.StatusOK {
			m.csrKeys[certKey{g.kind, certType}] = key
		}
		m.mu.Unlock()
		if busy != ua.StatusOK {
			return nil, busy
		}
	}
	out := uamethod.ServerConfigurationTypeCreateSigningRequestOutput{CertificateRequest: csr}
	return out.Pack(), ua.StatusOK
}

// keyBits is the size of the key of a certificate type for
// CreateSelfSignedCertificate's KeySizeInBits.
var keyBits = map[uint32][]int{
	id.EccNistP256ApplicationCertificateType:        {256},
	id.EccNistP384ApplicationCertificateType:        {384},
	id.EccBrainpoolP256r1ApplicationCertificateType: {256},
	id.EccBrainpoolP384r1ApplicationCertificateType: {384},
	id.EccCurve25519ApplicationCertificateType:      {255, 256},
	id.EccCurve448ApplicationCertificateType:        {448, 456},
}

var errKeySize = errors.New("server: key size not supported")

// generateKey returns a new key for a certificate of the type: the curve
// of an ECC application type, RSA of bits (0: the size of the current key,
// at least 2048), and for the other types (HttpsCertificateType, the TLS
// and user types) a key of the kind of the current one (RSA without one).
func generateKey(certType uint32, cur crypto.Signer, bits int) (crypto.Signer, error) {
	if !isAppType(certType) {
		switch k := cur.(type) {
		case *ecdsa.PrivateKey:
			if bits != 0 && bits != k.Curve.Params().BitSize {
				return nil, errKeySize
			}
			return ecdsa.GenerateKey(k.Curve, rand.Reader)
		case ed25519.PrivateKey:
			if bits != 0 && bits != 255 && bits != 256 {
				return nil, errKeySize
			}
			_, nk, err := ed25519.GenerateKey(rand.Reader)
			return nk, err
		}
		return generateRSA(cur, bits, false)
	}
	if isRSAType(certType) {
		return generateRSA(cur, bits, certType == id.RsaMinApplicationCertificateType)
	}
	if sizes := keyBits[certType]; bits != 0 && !slices.Contains(sizes, bits) {
		return nil, errKeySize
	}
	switch certType {
	case id.EccNistP256ApplicationCertificateType:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case id.EccNistP384ApplicationCertificateType:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case id.EccBrainpoolP256r1ApplicationCertificateType:
		return ecdsa.GenerateKey(brainpool.P256r1(), rand.Reader)
	case id.EccBrainpoolP384r1ApplicationCertificateType:
		return ecdsa.GenerateKey(brainpool.P384r1(), rand.Reader)
	case id.EccCurve25519ApplicationCertificateType:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	default: // EccCurve448ApplicationCertificateType: isAppType holds
		_, k, err := ed448.GenerateKey(rand.Reader)
		return k, err
	}
}

// generateRSA returns a new RSA key of bits: 2048, 3072 or 4096 (2048 only
// for RsaMinApplicationCertificateType); 0 keeps the size of the current
// RSA key, at least 2048.
func generateRSA(cur crypto.Signer, bits int, minType bool) (*rsa.PrivateKey, error) {
	if bits == 0 {
		bits = 2048
		if k, ok := cur.(*rsa.PrivateKey); ok && !minType {
			bits = max(k.N.BitLen(), 2048)
		}
	}
	switch {
	case minType && bits != 2048:
		return nil, errKeySize
	case bits != 2048 && bits != 3072 && bits != 4096:
		return nil, errKeySize
	}
	return rsa.GenerateKey(rand.Reader, bits)
}

var oidDomainComponent = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}

// parseSubjectName parses the SubjectName of CreateSigningRequest and
// CreateSelfSignedCertificate: X.500 name value pairs separated by '/'
// (Part 12 §7.10.10, CN=App/O=Company) or by ','.
func parseSubjectName(s string) (pkix.Name, error) {
	var n pkix.Name
	sep := ","
	if strings.Contains(s, "/") {
		sep = "/"
	}
	parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(s), "/"), sep)
	for _, p := range parts {
		k, v, ok := strings.Cut(p, "=")
		k, v = strings.ToUpper(strings.TrimSpace(k)), strings.Trim(strings.TrimSpace(v), `"`)
		if !ok || k == "" || v == "" {
			return n, x509.ErrUnsupportedAlgorithm
		}
		switch k {
		case "CN":
			n.CommonName = v
		case "O":
			n.Organization = append(n.Organization, v)
		case "OU":
			n.OrganizationalUnit = append(n.OrganizationalUnit, v)
		case "L":
			n.Locality = append(n.Locality, v)
		case "S", "ST":
			n.Province = append(n.Province, v)
		case "C":
			n.Country = append(n.Country, v)
		case "STREET":
			n.StreetAddress = append(n.StreetAddress, v)
		case "DC":
			n.ExtraNames = append(n.ExtraNames, pkix.AttributeTypeAndValue{Type: oidDomainComponent, Value: v})
		default:
			return n, x509.ErrUnsupportedAlgorithm
		}
	}
	return n, nil
}

// minCertLifetime is the shortest lifetime in days of a certificate of
// CreateSelfSignedCertificate. Part 12 §7.10.6 names no minimum and no default;
// it is a library interpretation: lifetimeInDays is "the lifetime of the
// Certificate in days" and the "validity period shall begin 1 day prior to
// calling this Method", so one of less than two days would be over when it is
// created.
const minCertLifetime = 2

// selfSignedValidity returns the validity period of a self-signed certificate
// that is created at now, in UTC. Days are added as calendar days, which have
// 24 hours in UTC: any UInt16 will do.
func selfSignedValidity(now time.Time, days uint16) (notBefore, notAfter time.Time) {
	notBefore = now.UTC().AddDate(0, 0, -1)
	return notBefore, notBefore.AddDate(0, 0, int(days))
}

// createSelfSignedCertificate is CreateSelfSignedCertificate (Part 12
// §7.10.6): a new key and a self-signed certificate for a slot, the group and
// type, that is empty, when the changes are applied. It returns the
// certificate. The status codes are those of its Method Result Codes, and
// Bad_InvalidArgument for an argument that is malformed or that the clause
// does not allow.
func (m *pushManager) createSelfSignedCertificate(ctx context.Context, c *MethodCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.ServerConfigurationTypeCreateSelfSignedCertificateInput](ctx, uamethod.ServerConfigurationTypeCreateSelfSignedCertificate, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	g, cur, certType, sc := m.certOfType(ctx, uamethod.ServerConfigurationTypeCreateSelfSignedCertificate, in.CertificateGroupID, in.CertificateTypeID)
	if sc != ua.StatusOK {
		return nil, sc
	}
	subject, dnsNames, ipNames, days, bits := in.SubjectName, in.DNSNames, in.IPAddresses, in.LifetimeInDays, in.KeySizeInBits
	refuse := func(arguments ...string) ua.StatusCode {
		return methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, uamethod.ServerConfigurationTypeCreateSelfSignedCertificate, arguments...)
	}
	tmpl := &x509.Certificate{}
	switch {
	case subject != "":
		name, err := parseSubjectName(subject)
		if err != nil {
			return nil, refuse("SubjectName")
		}
		tmpl.Subject = name
	case isAppType(certType):
		// "the SubjectName may be omitted and the Server creates a suitable
		// default based on the Server's ApplicationIdentity".
		tmpl.Subject = m.defaultSubject()
	default:
		return nil, refuse("SubjectName")
	}
	// "There shall be at least one entry in dnsName or IP address lists."
	if len(dnsNames) == 0 && len(ipNames) == 0 {
		return nil, refuse("DnsNames", "IpAddresses")
	}
	for _, d := range dnsNames {
		if d = strings.TrimSpace(d); d == "" || strings.ContainsAny(d, " /\\@") {
			return nil, refuse("DnsNames")
		}
		tmpl.DNSNames = append(tmpl.DNSNames, d)
	}
	for _, s := range ipNames {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil {
			return nil, refuse("IpAddresses")
		}
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	}
	// "For HttpsCertificateTypes the SubjectName shall be specified and have
	// the dnsName or IP Address as the common name."
	if certType == id.HTTPSCertificateType && !namesHost(tmpl) {
		return nil, refuse("SubjectName")
	}
	if uri := m.s.cfg.applicationURI; uri != "" {
		u, err := url.Parse(uri)
		if err != nil {
			return nil, ua.StatusBadInternalError
		}
		tmpl.URIs = []*url.URL{u}
	}
	key := certKey{g.kind, certType}
	if sc := m.checkEmpty(key, cur, c.SessionID); sc != ua.StatusOK {
		return nil, sc
	}
	if days < minCertLifetime {
		// "A Certificate cannot be created that matches the parameters
		// provided."
		m.logger().Info("push management: the self-signed certificate would not be valid", "lifetime_in_days", days)
		return nil, ua.StatusBadNotSupported
	}
	signer, err := generateKey(certType, cur.key, int(bits))
	if err != nil {
		// "The keySizeInBits is not supported."
		return nil, ua.StatusBadOutOfRange
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, ua.StatusBadInternalError
	}
	tmpl.SerialNumber = serial
	// "The validity period shall begin 1 day prior to calling this Method."
	tmpl.NotBefore, tmpl.NotAfter = selfSignedValidity(time.Now(), days)
	tmpl.BasicConstraintsValid = true
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageCertSign
	if _, ok := signer.(*rsa.PrivateKey); ok {
		tmpl.KeyUsage |= x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment
	}
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	der, err := uapolicy.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		// "A Certificate cannot be created that matches the parameters
		// provided."
		m.logger().Warn("push management: creating the self-signed certificate failed", "error", err)
		return nil, ua.StatusBadNotSupported
	}
	if _, sc := m.checkNewCert(certType, der); sc != ua.StatusOK {
		m.logger().Warn("push management: the self-signed certificate does not fit its type", "status", sc)
		return nil, ua.StatusBadNotSupported
	}
	m.mu.Lock()
	defer m.unlock()
	if _, sc := m.addCertLocked(ctx, c.SessionID, g, &pendingCert{key: key, old: cur.cert, cert: der, priv: signer}); sc != ua.StatusOK {
		return nil, sc
	}
	out := uamethod.ServerConfigurationTypeCreateSelfSignedCertificateOutput{Certificate: der}
	return out.Pack(), ua.StatusOK
}

// checkEmpty returns the status of creating a certificate for a slot: "If a
// Certificate is already assigned to the CertificateType slot then a
// Bad_InvalidState error is returned. If a transaction is in progress on
// another Session then the Server shall return Bad_TransactionPending" (Part
// 12 §7.10.6).
func (m *pushManager) checkEmpty(key certKey, cur groupCert, session *ua.NodeID) ua.StatusCode {
	m.mu.Lock()
	defer m.unlock()
	switch {
	case m.otherTxLocked(session):
		return ua.StatusBadTransactionPending
	case m.assignedLocked(key, cur, session):
		return ua.StatusBadInvalidState
	}
	return ua.StatusOK
}

// assignedLocked reports whether a slot, whose certificate is cur, has a
// certificate, counting the changes of the transaction of the session.
func (m *pushManager) assignedLocked(key certKey, cur groupCert, session *ua.NodeID) bool {
	if m.tx != nil && m.tx.session.Equal(session) {
		if p := m.tx.certs[key]; p != nil {
			return !p.deletes()
		}
	}
	return cur.cert != nil
}

// defaultSubject is the subject of an application instance certificate that
// is created without a SubjectName: the name and the manufacturer of the
// application.
func (m *pushManager) defaultSubject() pkix.Name {
	n := pkix.Name{CommonName: m.s.cfg.applicationName}
	if o := m.s.cfg.manufacturerName; o != "" {
		n.Organization = []string{o}
	}
	return n
}

// namesHost reports whether the common name of a certificate is one of its
// DNS names or IP addresses.
func namesHost(c *x509.Certificate) bool {
	cn := c.Subject.CommonName
	ip := net.ParseIP(cn)
	return slices.ContainsFunc(c.DNSNames, func(d string) bool { return strings.EqualFold(d, cn) }) ||
		ip != nil && slices.ContainsFunc(c.IPAddresses, ip.Equal)
}

// deleteCertificate is DeleteCertificate (Part 12 §7.10.7): removes the
// certificate of the group and type when the changes are applied. It
// fails with Bad_InvalidState if the group has no certificate of the type,
// counting the changes of the session's transaction; ApplyChanges refuses
// the deletion of a certificate an endpoint uses (checkDeletesLocked).
// Deleting and then creating or updating the certificate of the type in
// one transaction replaces it.
func (m *pushManager) deleteCertificate(ctx context.Context, c *MethodCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.ServerConfigurationTypeDeleteCertificateInput](ctx, uamethod.ServerConfigurationTypeDeleteCertificate, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	g, cur, certType, sc := m.certOfType(ctx, uamethod.ServerConfigurationTypeDeleteCertificate, in.CertificateGroupID, in.CertificateTypeID)
	if sc != ua.StatusOK {
		return nil, sc
	}
	m.mu.Lock()
	defer m.unlock()
	key := certKey{g.kind, certType}
	if !m.assignedLocked(key, cur, c.SessionID) {
		return nil, ua.StatusBadInvalidState
	}
	if _, sc := m.addCertLocked(ctx, c.SessionID, g, &pendingCert{key: key, old: cur.cert}); sc != ua.StatusOK {
		// With ApplyImmediately nothing stays pending: applyLocked ends the
		// transaction of a deletion it could not apply, and a transaction
		// being written is that change's, which the refusal leaves alone.
		return nil, sc
	}
	return nil, ua.StatusOK
}

// getCertificates is GetCertificates (Part 12 §7.10.8): the certificate
// types and the certificates of a group that are in use.
func (m *pushManager) getCertificates(ctx context.Context, _ *MethodCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.ServerConfigurationTypeGetCertificatesInput](ctx, uamethod.ServerConfigurationTypeGetCertificates, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	g, ok := m.group(in.CertificateGroupID)
	if !ok {
		return nil, methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, uamethod.ServerConfigurationTypeGetCertificates, "CertificateGroupId")
	}
	types, certs := m.groupCerts(g)
	tids := make([]*ua.NodeID, len(types))
	ders := make([][]byte, len(certs))
	for i := range types {
		tids[i] = ua.NewNumericNodeID(0, types[i])
		ders[i] = slices.Clone(certs[i].cert)
	}
	out := uamethod.ServerConfigurationTypeGetCertificatesOutput{CertificateTypeIDs: tids, Certificates: ders}
	return out.Pack(), ua.StatusOK
}

// getRejectedList is GetRejectedList (Part 12 §7.10.12).
func (m *pushManager) getRejectedList(_ context.Context, _ *MethodCaller, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	certs := m.rejectedList()
	if certs == nil {
		certs = [][]byte{}
	}
	out := uamethod.ServerConfigurationTypeGetRejectedListOutput{Certificates: certs}
	return out.Pack(), ua.StatusOK
}

// applyChanges is ApplyChanges (Part 12 §7.10.9): applies the transaction
// of the session. "If ApplyChanges is called and there is no active
// transaction then the Server returns Bad_NothingToDo"; a session other
// than the one that created the transaction gets Bad_SessionIdInvalid ("The
// session is not valid for the active transaction"); and "ApplyChanges
// returns Bad_InvalidState if any TrustList is still open for writing. No
// changes are applied and ApplyChanges can be called again after the
// TrustList is closed" (all §7.10.9).
func (m *pushManager) applyChanges(ctx context.Context, c *MethodCaller, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	m.mu.Lock()
	defer m.unlock()
	if sc := m.ownTxLocked(c.SessionID); sc != ua.StatusOK {
		return nil, sc
	}
	if m.writingLocked() {
		return nil, ua.StatusBadInvalidState
	}
	return nil, m.applyLocked(ctx)
}

// cancelChanges is CancelChanges (Part 12 §7.10.11): drops the
// transaction of the session, with the result codes of ApplyChanges:
// Bad_NothingToDo without an active transaction, Bad_SessionIdInvalid for
// another session.
func (m *pushManager) cancelChanges(_ context.Context, c *MethodCaller, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	m.mu.Lock()
	defer m.unlock()
	if sc := m.ownTxLocked(c.SessionID); sc != ua.StatusOK {
		return nil, sc
	}
	m.tx = nil
	m.endDiagnostics(ua.StatusBadRequestCancelledByClient)
	return nil, ua.StatusOK
}

// ownTxLocked checks that session may end the active transaction (Part 12
// §7.10.9, §7.10.11): Bad_NothingToDo when there is none, and
// Bad_SessionIdInvalid when another session created it. A transaction of a
// session that is gone is dropped, which leaves none ("Transactions are
// automatically cancelled when the Session that created it is closed",
// §7.10.2).
func (m *pushManager) ownTxLocked(session *ua.NodeID) ua.StatusCode {
	if sc := m.busyLocked(); sc != ua.StatusOK {
		return sc
	}
	if m.tx != nil && !m.tx.session.Equal(session) && !m.otherTxLocked(session) {
		m.tx = nil
		m.endDiagnostics(ua.StatusBadSessionClosed)
	}
	switch {
	case m.tx == nil:
		return ua.StatusBadNothingToDo
	case !m.tx.session.Equal(session):
		return ua.StatusBadSessionIDInvalid
	}
	return ua.StatusOK
}

// writingLocked reports whether a TrustList of the groups is open for
// writing.
func (m *pushManager) writingLocked() bool {
	for _, g := range m.groups {
		if g.file != nil && g.file.openForWriting() {
			return true
		}
	}
	return false
}

// resetToServerDefaults is ResetToServerDefaults (Part 12 §7.10.13): the
// trust lists and certificates the server was configured with take effect
// again, for new channels and connections. Pending changes, keys of
// signing requests and open TrustList handles are dropped. The server then
// announces the shutdown that the application does.
func (m *pushManager) resetToServerDefaults(ctx context.Context, c *MethodCaller, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	sc := m.resetDefaults(ctx, c)
	if sc == ua.StatusOK {
		m.announceReset()
	}
	return nil, sc
}

// resetShutdownDelay is the SecondsTillShutdown after ResetToServerDefaults, "a
// time that gives the Client a chance to receive the response to this Method".
const resetShutdownDelay = 10 * time.Second

// announceReset publishes the shutdown after ResetToServerDefaults: "the Server
// shall set the ServerState to SHUTDOWN and the shutdownReason to a localized
// message that warns Clients that their credentials may not work when the Server
// restarts" (Part 12 §7.10.13).
func (m *pushManager) announceReset() {
	m.s.SetServerState(ServerStateChange{
		State:               ua.ServerStateShutdown,
		SecondsTillShutdown: uint32(resetShutdownDelay / time.Second),
		Reason: ua.NewLocalizedTextWithLocale("The configuration was reset to the defaults of the server: "+
			"credentials may not work when the server restarts.", "en"),
	})
	if f := m.cfg.OnReset; f != nil {
		go f()
	}
}

// resetDefaults applies the configuration of the server.
func (m *pushManager) resetDefaults(ctx context.Context, c *MethodCaller) ua.StatusCode {
	m.mu.Lock()
	defer m.unlock()
	if sc := m.busyLocked(); sc != ua.StatusOK {
		return sc
	}
	if m.otherTxLocked(c.SessionID) {
		return ua.StatusBadTransactionPending
	}
	trust := map[groupKind]*trustList{}
	for _, g := range m.groups {
		tl, _ := newTrustList(g.initialTrust, m.cfg.MaxTrustListSize) // checked by the option
		trust[g.kind] = tl
	}
	var certs []*pendingCert
	for _, x := range m.initial.certs() {
		if t, ok := certTypeOf(x.certificate); ok {
			certs = append(certs, &pendingCert{key: certKey{groupApplication, t}, cert: x.certificate, priv: x.key})
		}
	}
	httpsKey := certKey{groupHTTPS, id.HTTPSCertificateType}
	if x := m.initial.https; x != nil {
		certs = append(certs, &pendingCert{key: httpsKey, cert: x.cert, issuers: x.issuers, priv: x.key})
	} else if x := m.https.Load(); x != nil {
		certs = append(certs, &pendingCert{key: httpsKey, old: x.cert})
	}
	// The certificates of the groups of the application; those the
	// defaults do not have are deleted.
	for _, g := range m.groups[numDefaultGroups:] {
		for _, t := range g.custom.types {
			key := certKey{g.kind, t}
			if x, ok := g.custom.initial[t]; ok {
				certs = append(certs, &pendingCert{key: key, cert: x.cert, issuers: x.issuers, priv: x.key})
			} else if x, ok := g.custom.get(t); ok {
				certs = append(certs, &pendingCert{key: key, old: x.cert})
			}
		}
	}
	now := time.Now()
	if sc := m.storeLocked(ctx, trust, certs, true, now); sc != ua.StatusOK {
		return sc
	}
	if m.tx != nil {
		m.tx = nil
		m.endDiagnostics(ua.StatusBadRequestCancelledByClient)
	}
	report := pushReportOf(ctx)
	for _, g := range m.groups {
		tl := trust[g.kind]
		if !reflect.DeepEqual(tl.data, g.trust.Load().data) {
			report.trustListChanged(g)
		}
		g.trust.Store(tl)
		g.lastUpdate.Store(now.UnixNano())
		g.resets++
		m.after = append(m.after, g.file.CloseAll)
	}
	clear(m.csrKeys)
	before := m.currentCerts()
	m.s.cfg.restoreIdentities(m.initial)
	m.https.Store(m.initial.https)
	for _, g := range m.groups[numDefaultGroups:] {
		g.custom.restore()
	}
	m.reportCerts(report, before)
	m.s.initEndpoints()
	m.recheckLocked(trust)
	m.evaluateAlarms()
	go m.changed()
	return ua.StatusOK
}
