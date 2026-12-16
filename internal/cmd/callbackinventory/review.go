package main

import (
	"regexp"
	"strings"
)

// Review is the recorded result of the review of a violating site (design
// callback-isolation §15 items 1 and 2): every R1, R1?, R2 and R2? site has
// one. TestViolationsReviewed fails when a site has none, and when more
// sites are open than the ratchet allows.
type Review struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
}

const (
	// verdictInfeasible: the path the analysis reports cannot occur; the
	// reason names the witness path and why it is not taken.
	verdictInfeasible = "infeasible"
	// verdictBounded: the application code runs at the site by design, in
	// the execution model of its category, and the reason names the bound
	// and the decision of the design that allows it.
	verdictBounded = "bounded"
	// verdictOpen: a confirmed violation, to be resolved in WS8.
	verdictOpen = "open"
	// verdictUnreviewed: no rule matches the site.
	verdictUnreviewed = "unreviewed"
)

type reviewRule struct {
	re      *regexp.Regexp
	verdict string
	reason  string
}

func rv(pattern, verdict, reason string) reviewRule {
	return reviewRule{re: regexp.MustCompile(pattern), verdict: verdict, reason: reason}
}

// reviewKey is what a review rule matches: the file, the function and the
// call of the site, the violations it has and the locks that may be held.
func reviewKey(s *Site) string {
	locks := make([]string, 0, len(s.Locks))
	for _, l := range s.Locks {
		locks = append(locks, l.Lock)
	}
	return s.File + " " + s.Function + " -> " + s.Call + " [" + strings.Join(s.Violates, ",") + "] {" + strings.Join(locks, " ") + "}"
}

// reviewOf returns the review of s, a site with violations.
func reviewOf(s *Site) *Review {
	k := reviewKey(s)
	for _, r := range reviewRules {
		if r.re.MatchString(k) {
			return &Review{Verdict: r.verdict, Reason: r.reason}
		}
	}
	return &Review{Verdict: verdictUnreviewed}
}

// reviewRules record the reviews; the first match wins.
var reviewRules = []reviewRule{
	// The process-wide random source (§4.2): replacing crypto/rand.Reader
	// is process configuration, outside the guarantee (LIMITATIONS.md).
	rv(` -> (crypto/rand\.(Int|Read|Prime)|crypto/rsa\.(EncryptOAEP|EncryptPKCS1v15|SignPSS|SignPKCS1v15|GenerateKey)|crypto/ed25519\.GenerateKey|github\.com/google/uuid\.(NewString|New|NewRandom)) `, verdictBounded,
		"process-wide crypto/rand.Reader (§4.2): its replacement is process configuration, outside the guarantee (LIMITATIONS.md)"),
	rv(`^uapolicy/(securitypolicy|ecc_curve448)\.go \S+ -> io\.ReadFull `, verdictBounded,
		"nonces and ephemeral keys from the process-wide crypto/rand.Reader (§4.2, LIMITATIONS.md)"),
	rv(`^internal/appcert/appcert\.go internal/appcert\.create -> `, verdictBounded,
		"the stdlib key and certificate creation with the process-wide crypto/rand.Reader (§4.2, §11.2); the lock serialises the creation of the instance certificate files"),
	// Curves: x509 parses certificates to the stdlib's named curves, and the
	// library's own curves (brainpool, Curve448) are library code; an
	// application ecdsa key with another curve is refused (uapolicy).
	rv(` -> (\(\*crypto/x509\.(Certificate|CertificateRequest)\)\.(CheckSignature|CheckSignatureFrom|Verify)|crypto/ecdsa\.(Verify|VerifyASN1|GenerateKey)|crypto/elliptic\.Curve\.\w+|crypto/x509\.MarshalPKCS8PrivateKey|crypto/x509\.ParseCertificate) `, verdictInfeasible,
		"the curves are the stdlib's named curves (x509 parsing) or the library's own (uapolicy brainpool, Curve448); uapolicy refuses an application ecdsa key with another curve, so no application elliptic.Curve runs"),
	// The custom signer of a secure channel (WS7, §11.2).
	rv(`^uapolicy/.* -> crypto\.Signer\.(Public|Sign) .*\{(uasc\.SecureChannel\.openingMu ?|uasc\.channelInstance\.Mutex ?)+\}$`, verdictBounded,
		"a custom crypto.Signer signs on a goroutine of its own, one call per channel, waited for at most the RequestTimeout (uasc/signer.go; §11.2 deviation: a signature covers the sequence number, so the channel waits for it)"),

	rv(`^uamethod/method\.go uamethod\.arguments -> func value parameter index `, verdictInfeasible,
		"the library calls ArgumentsFor only from ArgumentsIn (uamethod/method.go:206) with its own closure and from InputArguments/OutputArguments with zero; an index function of the application runs only when the application calls ArgumentsFor itself, under no lock of the library"),

	// Confirmed, to be resolved in WS8 (the fix each needs).
	rv(` -> server\.NameSpace\.\w+ `, verdictOpen,
		"a NameSpace of the application (AddNamespace) called under locks of the server: call it with no lock held, on the request's own execution (§8)"),
	rv(` -> (func value server\.Node\.val|func value parameter val) `, verdictOpen,
		"a value function of the application (NewNode, SetValueFunc) called under Node.mu and the locks of its callers: call it with no lock held, bounded as a data provider (§5)"),
	rv(` -> (func value t\d+ \(server\.Handler\)|ua\.Response\.Header) `, verdictOpen,
		"a Handler of the application (RegisterHandler) and the Response it returns, under serviceMu: run it outside serviceMu, as the built-in services are (§8)"),
	rv(` -> (ua\.BinaryEncoder\.Encode|ua\.DataTypeEncodings\.EncodingOf|func value ua\.codecOptions\.dynamic) `, verdictOpen,
		"codec code of the application (an encoder of a registered type, DataTypeEncodings, WithDynamicTypes) under channel, server and PubSub locks: encode and resolve before the locks"),
	rv(`^pubsub/pubsub\.go \(\*pubsub\.PubSub\)\.protect -> func value parameter f `, verdictOpen,
		"protect runs configuration work under PubSub.mu that reaches an EventSource and a KeySource of the application: call them after the lock"),
	rv(`^uapolicy/(x509_crl|x509_ext)\.go .* -> (crypto\.Signer\.(Public|Sign)|crypto/x509\.CreateRevocationList) .*\{gds/gdsserver\.GDS\.mu\}$`, verdictOpen,
		"the CA key of the application (a crypto.Signer: an HSM) signs certificates and CRLs under GDS.mu: sign outside the lock and commit the result after"),
	rv(`^uapolicy/keys\.go uapolicy\.KeyMatchesCertificate -> crypto\.Signer\.Public .*\{server\.pushManager\.mu\}$`, verdictOpen,
		"Public of the application's key under the lock of Push Management: compare before the lock"),
	rv(` -> func value (gds/gdsserver\.GDS\.now|pubsub/security\.(KeyService|KeyRing)\.now) \[R1[,\]]`, verdictOpen,
		"an application clock (gdsserver.Config.Now, security.WithClock) read under the lock: read it once before the lock and pass the time down (§4.2 clock snapshots)"),
	rv(`^server/clock\.go \(\*server\.Server\)\.(enterClock|runTimerOps) -> .* \{\}$`, verdictBounded,
		"the alarm clock of the application read once where the server is entered and its timers started and stopped where it is left, with no lock held, on the caller's goroutine (§4.2: one read per operation, no executor per clock read)"),
	rv(` -> (server\.Clock\.(Now|AfterFunc)|func value server\.conditionState\.(shelveTimer|delayTimer|reAlarmTimer)) `, verdictOpen,
		"the alarm clock (server.WithAlarmClock) under the condition locks: snapshot Now before them, arm and stop its timers after they are released (§4.2)"),
	rv(` -> uafx/fxstore\.Store\.Close `, verdictOpen,
		"the Close of the application's Store under the lock of the store adapter: mark closed under the lock, close after it"),
	rv(`^uafx/fxstore/domain\.go uafx/fxstore\.newBatchIDs -> io\.ReadFull `, verdictBounded,
		"DomainOptions.Rand is read once, by OpenDomain, before the domain exists (no gate); the library's stores open their domains without Rand: the process-wide crypto/rand.Reader (§4.2)"),
	rv(`^uafx/fxstore/file\.go \(\*uafx/fxstore\.FileStore\)\.read -> io\.ReadAll `, verdictInfeasible,
		"reads the library's own *os.File of the FileStore; no application reader"),
	rv(`^gds/gdsserver/auth\.go .* -> func value gds/gdsserver\.Config\.SelfAdmin `, verdictOpen,
		"Config.SelfAdmin of the application under GDS.mu: decide before the lock and revalidate (§8 authorization)"),
	rv(`^pubsub/security/policy\.go \S+ -> pubsub/security\.Policy\.KeyLength `, verdictInfeasible,
		"the policies of a KeyService come from PolicyByURI only (keyservice.go newGroup): library code; a Policy of the application reaches the codecs through a KeySource, never the KeyService"),
	rv(`^pubsub/security/policy\.go pubsub/security\.randomBytes -> io\.ReadFull .*\{pubsub/security\.KeyService\.mu\}$`, verdictInfeasible,
		"under KeyService.mu the reader is the library's keyDRBG (drbg.go), seeded from WithRandom by KeyService.lock before mu; WithRandom itself is read only without mu (newGroup with ks.src)"),
	rv(`^pubsub/security/(keypusher|policy)\.go .* -> (func value pubsub/security\.KeyPusherConfig\.OnError|io\.ReadFull) \[R1[,\]]`, verdictOpen,
		"application code under the KeyService or KeyPusher lock (OnError, the WithRandom source): report after the lock, draw key material before it"),
}
