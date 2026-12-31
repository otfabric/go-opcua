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
	rv(` -> (crypto/rand\.(Int|Read|Prime)|crypto/rsa\.(EncryptOAEP|EncryptPKCS1v15|SignPSS|SignPKCS1v15|GenerateKey)|crypto/ed25519\.GenerateKey|github\.com/cloudflare/circl/sign/ed448\.GenerateKey|github\.com/google/uuid\.(NewString|New|NewRandom)) `, verdictBounded,
		"process-wide crypto/rand.Reader (§4.2): its replacement is process configuration, outside the guarantee (LIMITATIONS.md)"),
	rv(`^uapolicy/(securitypolicy|ecc_curve448)\.go \S+ -> io\.ReadFull `, verdictBounded,
		"nonces and ephemeral keys from the process-wide crypto/rand.Reader (§4.2, LIMITATIONS.md)"),
	rv(`^internal/appcert/appcert\.go internal/appcert\.create -> `, verdictBounded,
		"the stdlib key and certificate creation with the process-wide crypto/rand.Reader (§4.2, §11.2); the lock serialises the creation of the instance certificate files"),
	// Curves: x509 parses certificates to the stdlib's named curves, and the
	// library's own curves (brainpool, Curve448) are library code; an
	// application ecdsa key with another curve is refused (uapolicy).
	rv(` -> (\(\*crypto/x509\.(Certificate|CertificateRequest)\)\.(CheckSignature|CheckSignatureFrom|Verify)|crypto/ecdsa\.(Verify|VerifyASN1|GenerateKey)|crypto/elliptic\.Curve\.\w+|crypto/x509\.(MarshalPKCS8PrivateKey|MarshalPKIXPublicKey|ParseCertificate|ParseCertificates|ParseCertificateRequest|ParsePKCS8PrivateKey|ParseECPrivateKey)|crypto/ecdh\.Curve\.GenerateKey) `, verdictInfeasible,
		"the curves are the stdlib's named curves (x509 parsing) or the library's own (uapolicy brainpool, Curve448); uapolicy refuses an application ecdsa key with another curve, so no application elliptic.Curve runs"),
	// The pooled states of a SecurityToken's HMAC.
	rv(`^uapolicy/crypto_hmac\.go \(\*uapolicy\.HMAC\)\.sum -> hash\.Hash\.(Reset|Write|Sum) `, verdictInfeasible,
		"the pool is unexported and has only what newHMAC puts there: a crypto/hmac state over a SHA-2 or SHA-1 hash that the security policy names, so no hash.Hash of the application runs"),
	// The application's keys: read once where they are configured.
	rv(`^uapolicy/(crypto_eddsa|ecc|ecc_curve448)\.go \(uapolicy\.\w+Suite\)\.signer -> crypto\.Signer\.Public \[[^\]]*\] \{\}$`, verdictBounded,
		"the key of the channel: the client (PrivateKeySigner) and the server (ApplicationIdentity, PushManagement) keep a key of the application with its public key read where it is configured (internal/signercache), so Public is the library's; its Sign runs on a goroutine of its own (uasc/signer.go, WS7)"),
	rv(`^uapolicy/(keys|pkcs12|securitypolicy|x509_crl|x509_csr|x509_ext|ecc_secret)\.go \S+ -> (crypto\.Signer\.(Public|Sign)|crypto/x509\.(CreateRevocationList|CreateCertificateRequest|CreateCertificate)|io\.ReadFull|func value parameter signerKey) \[R1\?\] \{\}$`, verdictBounded,
		"an exported function of uapolicy, run on its caller's goroutine with the caller's own key or random source and no lock of uapolicy; no static or dispatch path holds a library lock here (the R1? paths are field-based function values)"),
	// The custom signer of a secure channel (WS7, §11.2).
	rv(`^uapolicy/.* -> crypto\.Signer\.(Public|Sign) .*\{(uasc\.SecureChannel\.openingMu ?|uasc\.channelInstance\.Mutex ?)+\}$`, verdictBounded,
		"a custom crypto.Signer signs on a goroutine of its own, one call per channel, waited for at most the RequestTimeout (uasc/signer.go; §11.2 deviation: a signature covers the sequence number, so the channel waits for it)"),

	rv(`^internal/appcall/appcall\.go internal/appcall\.Encode -> interface\{Encode\(\) \(\[\]byte, error\)\}\.Encode `, verdictInfeasible,
		"the inline call is taken only for a type of this module (appcall.Library); an Encode of the application runs through appcall.Call"),
	rv(`^uamethod/method\.go uamethod\.arguments -> func value parameter index `, verdictInfeasible,
		"the library calls ArgumentsFor only from ArgumentsIn (uamethod/method.go:206) with its own closure and from InputArguments/OutputArguments with zero; an index function of the application runs only when the application calls ArgumentsFor itself, under no lock of the library"),

	// Transports (§4.1): a custom net.Conn, listener or dialer is used only
	// by its own connection, with only that connection's I/O serialisation.
	rv(`^internal/(mqtt|amqp)/\S+ \S+ -> .* \{\}$`, verdictBounded,
		"a broker connection's own loop and writer, with no lock (§4.1 custom net.Conn and dialer): it stalls only its connection; PubSub opens and closes a transport on the connection's own goroutine and waits for it at most teardownTimeout (pubsub/lifecycle.go)"),
	rv(`^internal/websocket/websocket\.go \(\*internal/websocket\.Conn\)\.RemoteAddr -> net\.Conn\.RemoteAddr .*server\.Server\.serviceMu`, verdictInfeasible,
		"under the server's locks the WebSocket connection is one the library accepted on its own listener (server/https.go; the server takes no application listener): RemoteAddr is the stdlib's"),
	rv(`^internal/websocket/\S+ \S+ -> \S+ \[[^\]]*\] \{(\S*(websocket\.Conn\.(wmu|dlmu)|wssJSONConn\.(wmu|mu)|SecureChannel\.openingMu|channelInstance\.Mutex|uacp\.Conn\.openMu) ?)*\}$`, verdictBounded,
		"the connection's own I/O serialisation (§4.1): the write and deadline locks of the WebSocket and its JSON connection and the secure channel's opening and instance locks belong to that one connection; a custom net.Conn of a client dialer stalls only its own channel"),
	rv(`^uacp/(conn|reverse|websocket|dial)\.go \S+ -> (io\.ReadFull|io\.CopyN|net\.Conn\.\w+|net\.Listener\.Accept|\(\*crypto/tls\.Conn\)\.\w+|\(\*net\.Dialer\)\.DialContext|func value uacp\.ReverseListenerConfig\.Filter|func value parameter match) .* \{\}$`, verdictBounded,
		"the connection's own receive, handshake or accept goroutine, or the caller's own (AcceptSince's match), with no lock (§4.1); a ReverseListener reads the Addr of an application listener once, when it is made; the client's dials go through its dial budget (WS7)"),
	rv(`^uacp/reverse\.go uacp\.NewReverseListener -> net\.Listener\.Addr .*\{opcua\.Client\.connMu\}$`, verdictInfeasible,
		"under Client.connMu the listener is ListenReverse's own (a stdlib TCP listener); an application listener is given to NewReverseListener by the application, with no lock of the library"),
	rv(`^uacp/reverse\.go uacp\.ListenReverse -> \(\*net\.ListenConfig\)\.Listen `, verdictInfeasible,
		"a zero net.ListenConfig: no Control function, the stdlib's listener"),
	rv(`^pubsub/transport/udp/udp\.go \S+ -> \(\*net\.ListenConfig\)\.ListenPacket `, verdictInfeasible,
		"the Control functions are the transport's own (socket options); no application code"),
	rv(`^pubsub/transport/(udp|eth)/\S+ \S+ -> func value t\d+ \(pubsub/transport\.Handler\) \[R2\] \{\}$`, verdictBounded,
		"the handler of the transport's own receive loop, with no lock: the PubSub runtime's (it hands messages over without waiting for the application) or, when an application uses the transport package itself, its own handler on its own transport (§4.1 custom PubSub transport)"),
	rv(`^pubsub/transport/transport\.go pubsub/transport\.Open -> func value t\d+ \(pubsub/transport\.Opener\) \[R1\?\] \{\}$`, verdictBounded,
		"the Opener of a registered transport runs on the caller's goroutine with no lock; PubSub opens a connection's transport on that connection's own goroutine (§4.1 custom PubSub transport, pubsub/lifecycle.go)"),

	// Confirmed, to be resolved in WS8 (the fix each needs).
	rv(`^server/namespace_request\.go \(server\.requestSpace\)\.\w+\$1 -> server\.NameSpace\.\w+ \[[^\]]*\] \{\}$`, verdictBounded,
		"a NameSpace of the application asked by a request: on the goroutine of the request, without the lock of the request order (outside), as a service of the server runs (§8); it blocks only that request"),
	rv(`^(server/(alarms\w*|attribute_service|decision|diagnostics\w*|event_monitor|file\w*|monitored_item_\w+|namespace_\w+|node\w*|nodeset2_\w+|pubsub\w*|push\w*|query_service|relative_path|roleset\w*|server|typetree|variable_attributes|view\w*|write_value)|uafx/fxserver/(cm\w*|connections|endpoint|logobject|restore|storedvars))\.go \S+ -> server\.NameSpace\.\w+ `, verdictBounded,
		"the library asks a NameSpace only through the view of the server (space, spaceList, spacehook.Space; never Namespace or Namespaces: TestNamespacesThroughView): AddNamespace, the one way in, makes one of the application an appSpace in the view, whose calls wait for one of the 16 calls of their NameSpace and for the data executor at most appSpaceLimit each and fail when it is not met; Node.ns is the server's own NodeNameSpace (TestAppSpace, TestAppSpaceFailures, TestAppSpaceSlots)"),
	rv(`^server/node\.go (\(\*server\.Node\)\.currentLocked -> func value server\.Node\.val|server\.callValue -> func value parameter val) `, verdictBounded,
		"Node.val is library code: setValueFuncLocked, the one place that sets it, stores boundedValue of a value function of the application, which runs it on a goroutine of its own with the deadline of appcall; the function itself is read only by requestValueFunc, for valueOutside and readBefore, which call it on the goroutine of a request without its lock (TestNodeValSetOnlyBySetter, TestBoundedValue)"),
	rv(`^server/node_bounded_value\.go server\.boundedValue\$1\$1 -> func value t\d+ \(server\.ValueFunc\) `, verdictBounded,
		"a value function of the application on a goroutine of appcall, with no lock, its caller waiting at most appcall.Limit"),
	rv(`^server/service_handlers\.go \(\*server\.Server\)\.applicationHandler\$1\$1 -> func value t\d+ \(server\.Handler\) \[R1\?\] \{\}$`, verdictBounded,
		"a Handler of the application (RegisterHandler) runs on the goroutine of its request without the lock of the request order (applicationHandler, outside), as the services of the server do (§8); it blocks only that request"),
	rv(`^server/(diagnostic_info|diagnostics|https)\.go \S+ -> ua\.Response\.Header `, verdictInfeasible,
		"the Response of a request is of package ua: the server's handlers return one, and applicationHandler fails a Handler of the application that returns anything but a non-nil pointer of package ua (libraryResponse, TestRegisterHandlerOtherResponse), so Header is the library's"),
	rv(` -> (ua\.BinaryEncoder\.Encode|ua\.DataTypeEncodings\.(EncodingOf|DataTypeOf)|func value ua\.codecOptions\.dynamic) `, verdictBounded,
		"codec code of the application (the BinaryEncoder of a type outside the module, DataTypeEncodings and the WithDynamicTypes function given to ua.WithDataTypeEncodings, ua.WithDynamicTypes or pubsub.WithDataTypeEncodings) runs through internal/appcall: on a goroutine of its own with a deadline of one second and at most 64 at a time; a call that panics, ends its goroutine or is late fails the encoding or knows no type. The library's own run inline"),
	rv(`^pubsub/pubsub\.go \(\*pubsub\.PubSub\)\.protect -> func value parameter f `, verdictBounded,
		"the EventSource of the application (SubscribeEvents and its cancel) runs on a goroutine of the runtime that Close waits for (PubSub.goApp), not where p.mu is released; a KeySource of the application is an isolatedSource (pubsub/keyisolation.go); the lock paths are dispatch-confidence paths through function values"),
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

	// SKS and GDS.
	rv(`^pubsub/security/policy\.go \(\*pubsub/security\.ctrPolicy\)\.NewMessageNonce -> io\.ReadFull `, verdictBounded,
		"nonceReader is crypto/rand.Reader, process-wide (§4.2, LIMITATIONS.md); tests replace it"),
	rv(`^pubsub/security/drbg\.go pubsub/security\.readSeed -> io\.ReadFull .* \{\}$`, verdictBounded,
		"the WithRandom source read for a seed with no lock, once per lock after keys were drawn (§4.2: one read per operation, before the locks)"),
	rv(`^(pubsub/security/(keyring|keyservice|keypusher)|gds/gdsserver/(gate|certdir))\.go \S+ -> func value (pubsub/security\.(KeyRing|KeyService)|gds/gdsserver\.GDS)\.now \[[^\]]*\] \{\}$`, verdictBounded,
		"the clock read with no lock, once per operation (§4.2 clock snapshots); the KeyRing of an SKS key source has no WithClock (time.Now) and an application's own KeyRing reads its clock on the application's own decode"),
	rv(`^pubsub/security/keyring\.go \(\*pubsub/security\.KeyRing\)\.setKeys -> pubsub/security\.Policy\.(URI|SplitKey) `, verdictInfeasible,
		"the KeyRing of an SKS key source has the policy of PolicyByURI (pubsub/sks/keysource.go): library code; an application's own KeyRing runs its Policy on the application's call"),
	rv(`^pubsub/security/authorize\.go pubsub/security\.Authorize -> func value t\d+ \(pubsub/security\.Authorizer\) \[R1\?\] \{\}$`, verdictBounded,
		"the Authorizer decides with no lock, on the caller's goroutine (§8: decide without locks, fail closed)"),
	rv(`^gds/gdsserver/\S+ \S+ -> gds/gdsserver\.Store\.\w+ \[R1\?\] \{\}$`, verdictBounded,
		"the Store of the GDS writes without GDS.mu and outside the lock of the request (GDS.unlocked, modulemethod.Outside), under the GDS gate, one change at a time, with the request's context (§9)"),
	rv(`^gds/gdsserver/auth\.go \(\*gds/gdsserver\.GDS\)\.askSelfAdminLocked\$1 -> func value t\d+ `, verdictBounded,
		"SelfAdmin decides without GDS.mu and its yes is revalidated after (§8; askSelfAdminLocked)"),
	rv(`^pubsub/security/keyservice\.go \(\*pubsub/security\.KeyService\)\.notify -> func value t\d+ \(func\(pubsub/security\.GroupEvent\)\) \[R1\?\] \{\}$`, verdictBounded,
		"the OnChange functions run on the goroutine of the application's change (AddSecurityGroup, RemoveSecurityGroup, UpdateConfiguration), with no lock"),
	rv(`^pubsub/security/update\.go \(\*pubsub/security\.KeyService\)\.tellRekeyed -> `, verdictInfeasible,
		"onRekey is unexported: its only function is the KeyPusher's groupRekeyed"),
	rv(`^pubsub/security/keypusher\.go \(\*pubsub/security\.KeyPusher\)\.notify -> func value t\d+ \(func\(string\)\) `, verdictBounded,
		"the native listeners of the library only (internal/pushhook: the server's model of the push targets); the OnChange functions of the application are delivered on the KeyPusher's lane"),
	rv(`^pubsub/security/(keypusher|keyservice|update)\.go \S+ -> (func value t\d+ \(func\((string|pubsub/security\.GroupEvent|securityGroupID string)\)\)|func value pubsub/security\.KeyPusherConfig\.OnError) `, verdictOpen,
		"an observer of the application (OnChange, OnError) called inline, on the key push loop: deliver it through a lane (observational model, internal/callback.Lane)"),
	rv(`^pubsub/security/keypusher\.go \S+ -> (func value pubsub/security\.KeyPusherConfig\.Dial|pubsub/security\.PushSession\.\w+) `, verdictBounded,
		"transport (§4.1, custom dialer): the dial and session of one push target run on that target's own goroutine with the target's Timeout, cancelled by Close; they block no other target, and Close waits for them at most the shutdown bound (ErrCloseTimeout)"),
	rv(`^pubsub/security/store\.go \S+ -> pubsub/security\.(SecurityGroupStore\.StoreSecurityGroups|PushTargetStore\.StorePushTargets) `, verdictBounded,
		"persistence (§9): the write runs without the locks on the goroutine of the change that holds the gate (the application's call, a method request, one push target); other changes fail with ErrStoreBusy after WithStoreWait, and the domain stays fenced until the store returns"),
	rv(`^pubsub/sks/keysource\.go \S+ -> func value pubsub/sks\.Config\.Dial `, verdictBounded,
		"transport (§4.1, custom dialer): the dial runs on the refresh of its own KeySource with the fetch Timeout; it blocks no other source, and Close waits for it at most the shutdown bound (ErrCloseTimeout)"),
	rv(`^pubsub/sks/puller\.go \(\*pubsub/sks\.Puller\)\.wanted\$1 -> func value t\d+ \(func\(\) \[\]\*ua\.EndpointDescription\) `, verdictBounded,
		"DefaultSecurityKeyServices runs on the Puller's own loop (or the application's Sync), which owns nothing else; Close waits for it at most the shutdown bound (ErrCloseTimeout)"),

	// The PubSub codecs.
	rv(`^pubsub/(uadp|jsonmsg)/\S+ \S+ -> func value pubsub/(uadp|jsonmsg)\.(Decode|Encode)Options\.\w+ `, verdictBounded,
		"the options of the codec are the runtime's own functions (pubsub/subscriber.go, action.go, publisher.go, discovery.go), which take no lock of the codec; an application that runs the codec itself runs its options on its own call"),
	rv(`^pubsub/uadp/\S+ \S+ -> pubsub/security\.(KeySource|Policy)\.\w+ `, verdictBounded,
		"the runtime hands its workers and the codecs only its own KeySources (keysrc: KeyRing, KeyService and sks sources without a clock, random source or policy of the application) or an isolatedSource, which runs one of the application through an executor with a deadline of one second and fails the message (pubsub/keyisolation.go)"),
	rv(`^internal/credentials/credentials\.go internal/credentials\.Encrypted -> internal/credentials\.Channel\.ChannelEncrypted \[R1\?\] \{\}$`, verdictBounded,
		"the client given to a method call (uamethod, SKS SetSecurityKeys), asked on the caller's goroutine with no lock"),
	rv(`^monitor/subscription\.go \(\*monitor\.Subscription\)\.deliver -> func value parameter cb \[R2\] \{\}$`, verdictBounded,
		"the handler runs on the subscription's own delivery pump, which owns nothing else; a slow handler fills only its subscription's bounded queue, whose overflow is dropped and counted (Dropped)"),

	// The client and its secure channel.
	rv(`^(client_alarms105|client_diagnostics|client_trace|uasc/secure_channel|uasc/secure_channel_instance|uasc/https)\.go \S+ -> ua\.Request\.(Header|SetHeader) \[[^\]]*\] \{\}$`, verdictBounded,
		"the request of the caller, on the caller's goroutine with no lock; the requests of the library are generated types; deliverMu is released across a Republish (republishForGap)"),
	rv(`^client_callbacks\.go \(\*opcua\.Client\)\.\w+ -> opcua\.(RetryPolicy\.ShouldRetry|ClientMetrics\.On\w+) \[[^\]]*\] \{\}$`, verdictBounded,
		"on the goroutine of the request, with no lock; deliverMu is released across a Republish (republishForGap)"),
	rv(`^(client_diagnostics|client_outcome|client_security|uasc/secure_channel|uasc/https)\.go \S+ -> func value (t\d+ \((func\(ua\.Response\) error|uasc\.ResponseHandler)\)|parameter h) \[[^\]]*\] \{\}$`, verdictBounded,
		"the response handler of the caller's request, with no lock, on the goroutine that waits for the response"),
	rv(`^(config\.go opcua\.(ApplyConfig -> func value t\d+ \(opcua\.Option\)|applyPendingPolicyID -> ua\.IdentityToken\.SetPolicyID)|internal/signercache/signercache\.go internal/signercache\.(Wrap|publicOf) -> crypto\.Signer\.Public|uasc/https\.go \S+ -> func value uasc\.Config\.JSONTypes) \[[^\]]*\] \{\}$`, verdictBounded,
		"configuration given by the application, run on its own goroutine (New, ApplyConfig, an Option) with no lock"),
	rv(`^uasc/https\.go \(\*uasc\.SecureChannel\)\.postHTTPS(\$3)? -> (\(\*net/http\.Client\)\.Do|io\.ReadCloser\.Close|io\.ReadAll) `, verdictBounded,
		"transport (§4.1): the request's own HTTP exchange with the context of the request, on its goroutine, no lock"),
	rv(`^uasc/secure_channel\.go \S+ -> func value (uasc\.Config\.(OpenSecureChannelAdmission|LocalIdentity|OpenSecureChannelHook)|t\d+ \(func\(req \*ua\.OpenSecureChannelRequest, status) `, verdictBounded,
		"functions of the server itself (server/channel_broker.go: openAdmission, localIdentity, the channel hook); the application code they reach is reviewed at its own site"),
	rv(`^uasc/secure_channel\.go \(\*uasc\.SecureChannel\)\.decodeAdmitted -> func value t\d+ \(func\(messageType string, reqID uint32, message \[\]byte, memory int\) error\) `, verdictBounded,
		"a hook of a server that uses package uasc itself; the library's server sets its own (channelBroker.admitDecode), which waits for room among its requests in flight and ends with the channel or the server. It runs with no lock on the goroutine that reads that one connection, which is how the connection is held back"),
	rv(`^uasc/secure_channel\.go \S+ -> func value uasc\.Config\.RenewalCertificateValidator `, verdictBounded,
		"the client's recheckPeer: its UntrustedCertificateHandler runs through the decision executor with the authorization budget (client_trust.go askUntrusted)"),
	rv(`^uasc/secure_channel\.go \S+ -> func value uasc\.Config\.ClientCertificateValidator `, verdictBounded,
		"the server's own function (channel_broker.go): a WithClientCertificateValidator of the application decides through the server's decision executor with the authorization budget and fails closed (decideClientCertificate); the trust lists of the library decide inline"),

	// UAFX.
	rv(`^uafx/fxcm/\S+ \S+ -> uafx/fxcm\.(Session|IdentifiedSession|Dialer|SecurityKeyServer|SecurityKeyPushServer|SecurityGroupOptions)\.\w+ \[[^\]]*\] \{\}$`, verdictBounded,
		"the peer sessions and key servers of the connection manager (transport, §4.1), called with no lock on the manager's run of one operation, with the operation's context and its timeouts (exec.go, verify.go, sks.go); a late run is fenced by the run's generation (WS6b)"),
	rv(`^uafx/fxserver/establish\.go \(\*uafx/fxserver\.call\)\.rollback -> func value t\d+ \(func\(\)\) `, verdictInfeasible,
		"the undo steps of the establish call are the library's own closures (linkUndo, restore)"),
	rv(`^uafx/fxserver/\S+ \S+ -> func value uafx/fxserver\.(ConnectionManagerOptions\.Authorizer|ConnectionOptions\.(ControlAuthorizer|AssetVerifier)) \[R1\?\] \{\}$`, verdictBounded,
		"decides with no lock on the goroutine of the method call, under the server's execution limit, and fails closed on a panic (§8)"),
	rv(`^uafx/fxserver/logstore\.go \(\*uafx/fxserver\.logStore\)\.attach -> func value uafx/fxserver\.logStore\.onError `, verdictBounded,
		"the errors of restoring, reported on the goroutine of the application that sets the log up, with no lock; the writer reports on the lane"),

	// The PubSub runtime.
	rv(`^pubsub/diagnostics\.go pubsub\.tokenOf -> `, verdictBounded,
		"the diagnostics of the application's own call, with no lock"),
	rv(`^pubsub/(keygate|safe|nonce)\.go \S+ -> pubsub/security\.(KeySource\.\w+|KeyRequester\.RequestKeys|Policy\.URI) `, verdictBounded,
		"the runtime hands its workers and the codecs only its own KeySources (keysrc: KeyRing, KeyService and sks sources without a clock, random source or policy of the application) or an isolatedSource, which runs one of the application through an executor with a deadline of one second and fails the message (pubsub/keyisolation.go)"),
	rv(`^pubsub/(safe|lifecycle)\.go \S+ -> (pubsub/transport\.(Connection|QoSLimiter)\.\w+|func value t\d+ \(func\(\) error\)) `, verdictBounded,
		"transport (§4.1, custom PubSub transport): on the connection's own goroutine with the connection's context, guarded (safe.go); one connection blocks no other, and Close waits for it at most teardownTimeout"),
	rv(`^pubsub/compression\.go \S+ -> (pubsub\.versioned\.Version|\(\*compress/gzip\.Writer\)\.\w+|compress/gzip\.NewReader|io\.ReadAll) `, verdictInfeasible,
		"library code on bytes in memory: the runtime's own versioned messages and compress/gzip over a bounded buffer"),
	rv(`^pubsub/codec\.go \S+ -> func value pubsub/uadp\.DecodeOptions\.Accept `, verdictBounded,
		"the runtime's own Accept (pubsub/subscriber.go), no lock of the codec"),
	rv(`^pubsub/event_queue\.go pubsub\.subscribeEvents -> pubsub\.(Audit)?EventSource\.Subscribe(Audit)?Events `, verdictBounded,
		"the EventSource of the application is subscribed by startWriter on a goroutine of the runtime (goWriterEvents) that Close waits for, with no lock held, as before WS5 split the call into subscribeEvents"),
	rv(`^pubsub/\S+ \S+\$\d+(\$\d+)* -> .* \[R1\?\] \{\}$`, verdictBounded,
		"application code run by the runtime in protect or guard (pubsub/safe.go) with no lock held (WS5, v1.77.0 to v1.81.0: hooks before p.mu, lanes for handlers and writers, DataSource on its own goroutine); the possible lock paths are field-based function values"),

	// The server.
	rv(`^server/(diagnostics_access|user_attributes|audit)\.go \S+ -> server\.(\w*AccessController)\.\w+ \[R1\?, ?R2\] `, verdictBounded,
		"an AccessController of the application: on a request it runs on the worker of that request; for the sampling and publishing of monitored items it runs through the authorization executor (decideOffWorker: bounded by the execution limit, fails closed, late answer discarded); for event delivery through the authorization stage of the subscription (§4 authorization)"),
	rv(`^server/diagnostics_access\.go \(\*server\.Server\)\.checkBrowse -> `, verdictBounded,
		"an AccessController of the application: on a request it runs on the worker of that request; for the sampling and publishing of monitored items it runs through the authorization executor (decideOffWorker: bounded by the execution limit, fails closed, late answer discarded); for event delivery through the authorization stage of the subscription (§4 authorization)"),
	rv(`^server/file\.go \(\*server\.FileObject\)\.shut\$1 -> server\.FileContent\.Close \[[^\]]*\] \{\}$`, verdictBounded,
		"the content of a file of the application closes on a goroutine of its own (shut); the session reaper, Server.Close and the requests wait for it at most fileCloseBound, for all the handles of a session at once (awaitShut, TestFileCloseBounded)"),
	rv(`^server/value_writer\.go \(\*server\.Server\)\.callValueWriter -> func value server\.valueWriteJob\.writer \[R1\?, ?R2\] `, verdictBounded,
		"a ValueWriter of the application runs on a goroutine of its own Write (runValueWriters), with no lock, its context ended by the TimeoutHint and by Close; Server.Close waits for the writers at most writersCloseBound (TestCloseValueWritersBounded)"),
	rv(`^server/push\.go server\.runAll -> func value t\d+ \(func\(\)\) `, verdictInfeasible,
		"the library's own undo closures"),
	rv(`^server/(pubsub_bridge|pubsub_store)\.go \S+ -> `, verdictBounded,
		"the PubSub configuration hook, store and restorer run with no lock under the txn reservation of the configuration domain (WS6a: staged, unsettled outcomes reconciled by the settle loop, §9)"),
	rv(`^server/(session_roles\.go \S+ -> func value t\d+ \(server\.RoleMapper\)|discovery_register\.go \S+ -> func value server\.registrationConfig\.validator|discovery_lds\.go \S+ -> func value server\.ldsConfig\.callback|subscription_service\.go \S+ -> ua\.Request\.Header) `, verdictBounded,
		"on the goroutine of its own operation (ActivateSession, the registration of the server, RegisterServer, CreateSubscription) with no lock; it blocks only that operation"),
	rv(`^server/\S+ \S+ -> .* \[R1\?\] \{\}$`, verdictBounded,
		"no lock on any static path: serial methods run their application code in outside (WS4), decisions decide without locks and are revalidated (§8), stores are staged (WS6); the possible lock paths are field-based function values to locks of other packages (filetransfer.resolver.mu, PubSub.callMu, PubSub.mu) whose function fields hold no server function"),
}
