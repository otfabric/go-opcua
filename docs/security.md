# Security Guide

> Configuring OPC-UA security for the `github.com/otfabric/go-opcua` library.

---

## Overview

OPC-UA security operates at the transport level using a two-phase key exchange:

1. **Asymmetric handshake** — `OpenSecureChannel` signed with the RSA or ECC application certificate to establish trust and exchange nonces
2. **Symmetric session** — message protection (AES-CBC with HMAC, or AES-GCM / ChaCha20-Poly1305 for the AEAD policies) with keys derived from the exchanged nonces

The library handles this automatically. You configure certificates, policies, and authentication modes; the protocol layers do the rest. What an upgrade from an earlier version needs is in [upgrading.md](upgrading.md).

---

## Secure Defaults

A client refuses to run without message security unless asked to, and trusts only what it is told to trust:

- **No security is a deliberate opt-in.** `NewClient` returns `errors.ErrInsecureNotAllowed` when the resulting configuration is policy None and mode None, however it was reached (no options, `SecurityPolicy("None")`, or a None endpoint given to `SecurityFromEndpoint`). `opcua.InsecureNoSecurity()` opts in. Policy None stays fully supported, as the specification defines it.
- **Obsolete security policies are a deliberate opt-in.** A client refuses Basic128Rsa15 and Basic256 with `errors.ErrObsoleteSecurityPolicy`; `opcua.AllowObsoleteSecurityPolicies` allows each by name ([Obsolete Security Policies](#obsolete-security-policies)).
- **A server offers no security only when asked to.** `Server.Start` returns `errors.ErrInsecureNotAllowed` for a server with no security configured, or with `EnableSecurity("None", …)`; `server.InsecureNoSecurity()` opts in. A secure-only server still answers the discovery services.
- **Exceptions defined by the specification:** the discovery helpers `GetEndpoints`, `FindServers`, `FindServersOnNetwork` and `DiscoverServers` need no opt-in, and neither do `opc.https` and `opc.wss`, which TLS secures.
- **A missing server certificate is an error.** With Sign or SignAndEncrypt, a server that presents no certificate is refused (`errors.ErrNoCertificate`).
- **The discovery answer is verified.** A client whose endpoint was selected from a `GetEndpoints` answer compares that answer with the endpoints of the CreateSession response and refuses the connection when they differ (`ua.StatusBadSecurityChecksFailed`, see [Auto-Detection](#auto-detection)); `InsecureSkipDiscoveredEndpointsCheck()` turns this off.
- **Trust comes from your trust list only.** Server certificates are validated against `TrustedCertificates` and `TrustList`. The system CA pool is not used, because it serves web PKI names, not OPC UA application instance certificates (Part 4 §6.1.3). TLS for `opc.https` and `opc.wss` keeps its own roots (`TLSConfig`).
- **UAFX connections need the Role ConnectionAdmin.** From v1.50.0, `fxserver.EnableConnections` gives EstablishConnections and CloseConnections RolePermissions for ConnectionAdmin where nothing else decides who may call them, as Part 81 §6.2.4.1 and §6.2.5.1 recommend ([UAFX guide](uafx.md#who-may-call-them)). `fxserver.ConnectionOptions.LegacyConnectionPermissions` restores the open Methods of earlier versions.
- **Every certificate management Method needs the SecurityAdmin's RolePermissions.** From v1.50.0 GetCertificates, CreateSelfSignedCertificate and DeleteCertificate, which the server adds for push management, have the RolePermissions namespace 0 gives UpdateCertificate, unless they have others ([below](#push-certificate-management)). `PushManagement.LegacyMethodPermissions` restores the access before v1.50.0 and logs a warning.

A server trusts only the client applications it is told to trust:

- **A server without a trust list trusts no client application certificate** (since v1.50.0). Without `WithClientTrustList`, `WithClientCertificateTrustList`, `WithClientCertificateValidator` or `WithPushManagement` it validates against an empty trust list: OpenSecureChannel with a SecurityPolicy other than None is refused with `Bad_SecurityChecksFailed` ("If this check fails on the Server side, the error Bad_SecurityChecksFailed shall be reported back to the Client", Part 4 §6.1.3 Table 100), and so is CreateSession over `opc.https` and `opcua+uajson`. The server starts; `Server.SetClientTrustList` gives it the list later, for example the one read from a GDS. SecurityPolicy None is not affected: its certificate is ignored (Part 4 §5.7.2.2). `server.WithInsecureAcceptUntrustedClientCertificates()` restores the earlier behaviour, see [below](#accepting-untrusted-client-certificates).

---

## Security Policies

The `uapolicy` package implements fourteen security policies:

| Policy | Encryption | Signature | Application key | Status |
|--------|-----------|-----------|-----------------|--------|
| **None** | — | — | — | Active |
| **Basic128Rsa15** | AES-128-CBC | HMAC-SHA1 | RSA 1024-bit+ | Deprecated |
| **Basic256** | AES-256-CBC | HMAC-SHA1 | RSA 1024-bit+ | Deprecated |
| **Basic256Sha256** | AES-256-CBC | HMAC-SHA256 | RSA 2048-bit+ | Active |
| **Aes128_Sha256_RsaOaep** | AES-128-CBC | HMAC-SHA256 | RSA 2048-bit+ | Modern |
| **Aes256_Sha256_RsaPss** | AES-256-CBC | HMAC-SHA256 | RSA 2048-bit+ | Modern |
| **ECC_nistP256** | AES-128-CBC | HMAC-SHA256 | ECDSA P-256 or P-384 | ECC (OPC UA 1.05) |
| **ECC_nistP384** | AES-256-CBC | HMAC-SHA384 | ECDSA P-384 | ECC (OPC UA 1.05) |
| **ECC_nistP256_AesGcm** | AES-128-GCM | AES-128-GCM tag | ECDSA P-256 or P-384 | ECC, AEAD (OPC UA 1.05.07) |
| **ECC_nistP256_ChaChaPoly** | ChaCha20-Poly1305 | Poly1305 tag | ECDSA P-256 or P-384 | ECC, AEAD (OPC UA 1.05.07) |
| **ECC_curve25519** | ChaCha20-Poly1305 | Poly1305 tag | Ed25519 | ECC, AEAD (OPC UA 1.05.07) |
| **ECC_brainpoolP256r1** | AES-128-CBC | HMAC-SHA256 | ECDSA brainpoolP256r1 or brainpoolP384r1 | ECC (OPC UA 1.05) |
| **ECC_brainpoolP384r1** | AES-256-CBC | HMAC-SHA384 | ECDSA brainpoolP384r1 | ECC (OPC UA 1.05) |
| **ECC_curve448** | ChaCha20-Poly1305 | Poly1305 tag | Ed448 | ECC, AEAD (OPC UA 1.05.07) |

Everything is implemented with the Go standard library, except ChaCha20-Poly1305, which comes from `golang.org/x/crypto`, Ed448 and X448, which come from `github.com/cloudflare/circl`, and the Brainpool curves, which come from `github.com/ProtonMail/go-crypto` (see [Brainpool and Curve448](#brainpool-and-curve448) for why, and for what that costs).

**Recommendation:** Use `Basic256Sha256` for broad compatibility or `Aes256_Sha256_RsaPss` for maximum security with RSA certificates. `Basic128Rsa15` and `Basic256` are deprecated by the OPC Foundation and need an opt-in ([Obsolete Security Policies](#obsolete-security-policies)). Use the ECC policies where the peer supports them and you want forward secrecy and small keys; among them prefer the four with authenticated encryption (AEAD); the first three are the ones current stacks enable by default.

### Obsolete Security Policies

"Obsolete Security Policies shall not be enabled / usable without administrative intervention" (ConformanceUnit Security Policy Required of the UACore 1.05 Profiles). `Basic128Rsa15` and `Basic256` (`ua.IsObsoleteSecurityPolicy`) stay implemented for servers that offer nothing better, such as controllers without newer firmware, and a client refuses them unless it is told which one to use:

```go
c, err := opcua.NewClient(ep.EndpointURL,
    opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
    opcua.AllowObsoleteSecurityPolicies(ua.SecurityPolicyURIBasic256), // or "Basic256"
    // certificate, key and trust as with any other policy
)
```

- **Where it applies.** `NewClient` returns `errors.ErrObsoleteSecurityPolicy` when the policy of the SecureChannel or of the user identity token (its UserTokenPolicy, also over a channel with another policy or TLS) is obsolete and not allowed, however it was chosen. The SecureChannel (`uasc.NewSecureChannel`, `NewHTTPSChannel`, `NewHTTPSJSONChannel`, each `Open` and renewal, `EncryptUserPassword`, the user token signatures) checks `uasc.Config.ObsoleteSecurityPolicies` as well, so a reconnect or an application on `uasc` does not go around it. GDS, SKS and UAFX clients take the option with their other client options (`sks.EndpointDialer.Options`, `fxcm.ClientDialer.Options`).
- **Each policy on its own.** Allowing `Basic256` does not allow `Basic128Rsa15`. The server certificate is validated as with any other policy. The client logs each obsolete policy it uses at Warn when it connects or reconnects.
- **Endpoint selection.** Without the name of a policy, `opcua.SelectEndpoint`, `SelectEndpointForTransport` and `ua.SelectEndpoint` skip obsolete policies, also with the option, and select no weaker mode (Sign or None) in place of one that the server ranks higher: the error wraps `errors.ErrNoMatchingEndpoint` and `errors.ErrObsoleteSecurityPolicy`. Name the policy to select its endpoint.
- **User token policies.** `SecurityFromEndpoint` takes the first UserTokenPolicy of the type; one with an obsolete policy gives way to a later one with another policy, but not to None.
- **Servers.** A server offers the policies of `EnableSecurity`, which is the administrative step. Its registration with a discovery server is a client: `server.RegisterObsoleteSecurityPolicies` allows the policies there.

**Migration from v1.42.** A client of a server with only `Basic128Rsa15` or `Basic256` endpoints fails with `ErrObsoleteSecurityPolicy`: give `AllowObsoleteSecurityPolicies` with the policy of that server, and name the policy where the endpoint is selected.

### ECC Security Policies

`ECC_nistP256` and `ECC_nistP384` are the elliptic curve policies of OPC UA 1.05 (Part 6 §6.8). They work differently from the RSA policies. The newer policies with authenticated encryption share everything in this table and are described in [the next section](#ecc-policies-with-authenticated-encryption):

| | RSA policies | ECC policies |
|---|---|---|
| Application certificate | RSA | ECDSA on P-256 / P-384 |
| OpenSecureChannel messages | signed and encrypted (RSA) | signed (ECDSA); not encrypted |
| Nonces | random bytes, of the SecureChannelNonceLength of the policy; another length of the peer is `Bad_NonceInvalid` (§5.6.2.2 of Part 4) | ephemeral ECDH public keys |
| Symmetric keys | P_SHA256 over both nonces | HKDF over the ECDH shared secret |
| Forward secrecy | no | yes: fresh ephemeral keys for every SecurityToken, including renewals |
| Passwords and issued tokens | passwords RSA encrypted (§7.40.2.2 of Part 4), those of more than 64 bytes and issued tokens in an `RsaEncryptedSecret` (§7.40.2.4) | `EccEncryptedSecret`: ephemeral key agreement + ECDSA signature |
| Sequence numbers | start below 1024 | start at 0 |

Nothing about this shows in the API beyond the key type: pick the policy, supply an ECC certificate and key.

```go
// Client: an ECDSA key instead of an RSA key.
c, _ := opcua.NewClient(endpoint,
    opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeUserName), // an ECC_nistP256 endpoint
    opcua.CertificateFile("client-ecc.crt"),
    opcua.PrivateKeyFile("client-ecc.key"),   // PKCS #8 or SEC 1 ("EC PRIVATE KEY")
    opcua.AuthUsername("operator", "s3cret"), // protected with an EccEncryptedSecret
    opcua.TrustedCertificates(ca),
)
```

A server that offers RSA **and** ECC endpoints needs one application instance certificate per key type. `server.ApplicationIdentity` adds them; for every SecureChannel the server uses the certificate that fits the policy the client asked for, and every endpoint advertises the certificate of its policy:

```go
s, _ := server.New(
    server.Certificate(rsaCert), server.PrivateKey(rsaKey),  // RSA policies
    server.ApplicationIdentity(p256Cert, p256Key),           // ECC_nistP256
    server.ApplicationIdentity(p384Cert, p384Key),           // ECC_nistP384 (and ECC_nistP256)
    server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
    server.EnableSecurity("ECC_nistP256", ua.MessageSecurityModeSignAndEncrypt),
    server.EnableSecurity("ECC_nistP384", ua.MessageSecurityModeSignAndEncrypt),
)
```

All certificates of one application should carry the same `ApplicationURI`. `Start` fails if an ECC policy is enabled without a certificate that fits it.

Things to know:

- **Key type and policy must match.** See the table below. An RSA certificate on an ECC policy (or the reverse), an ECDSA certificate on `ECC_curve25519` (or the reverse), a NIST certificate on a Brainpool policy (or the reverse), or an Ed25519 certificate on `ECC_curve448` (or the reverse), is rejected, on the client with `ErrInvalidSecurityConfig` before anything is sent.
- **Keys in an HSM.** An ECC application key only ever signs, so `PrivateKeySigner`, `AuthPrivateKeySigner` and `ApplicationIdentity` accept any `crypto.Signer` with an ECDSA (NIST or Brainpool curve), Ed25519 or Ed448 (`github.com/cloudflare/circl/sign/ed448`) public key. (RSA keys also decrypt and must be `*rsa.PrivateKey`.)
- **Ranking.** ECC endpoints get a higher `SecurityLevel` than the RSA ones, and the AEAD policies a higher one than the others: `ECC_curve448` (113) > `ECC_curve25519` (103) > `ECC_nistP256_ChaChaPoly` (93) > `ECC_nistP256_AesGcm` (83) > `ECC_nistP384` (73) > `ECC_brainpoolP384r1` (71) > `ECC_nistP256` (63) > `ECC_brainpoolP256r1` (61) > `Aes256_Sha256_RsaPss` (53) > … (`SignAndEncrypt`; `Sign` is one less). The numbers continue the existing scheme of one decade per policy. Within the AEAD group the order is by what a policy adds: AES-GCM, then ChaCha20-Poly1305 (a 256 bit key, constant time without hardware support), then Curve25519 with Ed25519 certificates, then Curve448 (the same construction at a 224 bit security level). A Brainpool policy ranks just below its NIST counterpart: the same strength, an implementation that is not constant time. A client can only use the endpoints its certificate fits; see [Auto-Detection](#auto-detection).
- **Brainpool and Curve448** (`ECC_brainpoolP256r1`, `ECC_brainpoolP384r1`, `ECC_curve448`) need certificates `crypto/x509` cannot handle; see [Brainpool and Curve448](#brainpool-and-curve448).
- **Unknown policies** (`ECC_nistP521`, `ECC_brainpoolP512r1` and anything else not in the table): a client refuses them by name with `ErrUnsupportedSecurityPolicy`.
- **Peers.** Proven against open62541 v1.5.11 (OpenSSL) in both directions. Recent revisions of Part 7, and open62541 with them, treat `ECC_nistP256` / `ECC_nistP384` as superseded by the AEAD policies; open62541 keeps them available but no longer enables them by default.
- **`Sign` mode key derivation.** Part 6 §6.8.1 Step 1 (1.05.07): "When not using AuthenticatedEncryption with Sign only, the EncryptionKeyLength and InitializationVectorLength are set to 0" in the calculation of `L`, the length that goes into the HKDF salt and that is derived. This library does that for `ECC_nistP256`, `ECC_nistP384`, `ECC_brainpoolP256r1` and `ECC_brainpoolP384r1` since v1.35.0, as open62541 does since v1.5.10. open62541 v1.5.9 and earlier, and this library before v1.35.0, derive all three keys in every mode; the two give different signing keys, so a `Sign` channel between them fails. `opcua.ECCSignLegacyKeyLength()` and `server.ECCSignLegacyKeyLength()` restore the old derivation for such a peer. `SignAndEncrypt` is the same in both.

### ECC Policies with Authenticated Encryption

`ECC_nistP256_AesGcm`, `ECC_nistP256_ChaChaPoly` and `ECC_curve25519` are the ECC policies of OPC UA 1.05.07. They are the ECC policies open62541 v1.5.11 enables by default. Using one is a matter of naming it and supplying a certificate of the right key type:

| Policy | Application certificate | Signatures | Key agreement | Cipher |
|---|---|---|---|---|
| `ECC_nistP256_AesGcm` | ECDSA P-256 (or P-384) | ECDSA-SHA256 | ECDH P-256 | AES-128-GCM |
| `ECC_nistP256_ChaChaPoly` | ECDSA P-256 (or P-384) | ECDSA-SHA256 | ECDH P-256 | ChaCha20-Poly1305 |
| `ECC_curve25519` | Ed25519 | Ed25519 | X25519 | ChaCha20-Poly1305 |
| `ECC_curve448` | Ed448 | Ed448 | X448 | ChaCha20-Poly1305 |
| `ECC_nistP256` | ECDSA P-256 (or P-384) | ECDSA-SHA256 | ECDH P-256 | AES-128-CBC + HMAC-SHA256 |
| `ECC_nistP384` | ECDSA P-384 | ECDSA-SHA384 | ECDH P-384 | AES-256-CBC + HMAC-SHA384 |

A P-256 certificate therefore serves three policies and an Ed25519 certificate one. A server that offers all of them has an RSA, an ECDSA and an Ed25519 certificate (`server.ApplicationIdentity`, once each). X.509 user certificates follow the same rule: an Ed25519 user certificate for `ECC_curve25519`, an ECDSA one for the others.

```go
// Client: Curve25519 with an Ed25519 certificate (PKCS #8 key file).
c, err := opcua.NewClient("opc.tcp://server:4840",
    opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous), // an ECC_curve25519 endpoint
    opcua.CertificateFile("client-ed25519-cert.pem"),
    opcua.PrivateKeyFile("client-ed25519-key.pem"),
    opcua.TrustedCertificates(ca),
)

// Server: all three, next to whatever else it offers.
srv, err := server.New(
    server.ApplicationIdentity(p256Cert, p256Key),       // ECC_nistP256_AesGcm, _ChaChaPoly (and ECC_nistP256)
    server.ApplicationIdentity(ed25519Cert, ed25519Key), // ECC_curve25519
    server.EnableSecurity("ECC_nistP256_AesGcm", ua.MessageSecurityModeSignAndEncrypt),
    server.EnableSecurity("ECC_nistP256_ChaChaPoly", ua.MessageSecurityModeSignAndEncrypt),
    server.EnableSecurity("ECC_curve25519", ua.MessageSecurityModeSignAndEncrypt),
    // ...
)
```

What is different on the wire (all of it handled by the library):

- **Message chunks.** A chunk of an open channel has no padding and ends in a 16 byte authentication tag instead of an HMAC. In `SignAndEncrypt` mode the 16 header bytes (message header, SecureChannelId, TokenId) are authenticated and everything after them, the sequence header included, is encrypted. In `Sign` mode nothing is encrypted and the tag covers the whole chunk.
- **Nonces.** Every chunk is sealed with its own nonce: the derived IV with its first eight bytes XORed with the TokenId and with the sequence number of the chunk sent before it in the same direction. Each direction of each SecurityToken has its own key, a renewal changes key, IV and TokenId together, and the library refuses to seal a chunk whose nonce could have been used with the key before (which would take 2^32 chunks under one token). A chunk that is modified, truncated, repeated or delivered out of order fails the tag check and closes the channel.
- **Keys.** HKDF-SHA256 over the shared secret as for the other ECC policies, but without a signing key: `EncryptingKey | IV` (16 + 12 bytes for AES-GCM, 32 + 12 for ChaCha20-Poly1305).
- **Passwords and issued tokens.** The `EccEncryptedSecret` is sealed with the cipher of the policy: the header of the secret is the additional authenticated data, the IV is used as derived, and the tag follows the ciphertext.
- **SecureChannelEnhancements** (`ECC_nistP256_AesGcm` and `ECC_nistP256_ChaChaPoly`; `uapolicy.SecureChannelEnhancements` tells):
  - *ChannelThumbprint.* The signature of the first OpenSecureChannel response also covers the signature of the request. That signature identifies the channel to both applications (`SecureChannel.ChannelThumbprint`).
  - *Key chaining.* A renewal derives its keys from the new shared secret XORed with the key material of the previous token, so the keys of every token depend on all exchanges since the channel was opened.
  - *Channel bound signatures.* The signatures of CreateSession and ActivateSession (and of an X.509 user token) cover the ChannelThumbprint, both session nonces and SHA-256 hashes of the certificates instead of a certificate and a nonce. A signature captured on one channel is of no use on another. When a client reconnects, it activates its session on the new channel with a signature for the new thumbprint.

**Where this follows open62541 rather than the text of the specification.** The policies are new and the implementations had no second stack to test against when this was written; the behaviour here is the one proven against open62541 v1.5.11, the reference being its source. Known differences from OPC UA Part 6 / Part 4 v1.05.07 as published:

| Topic | Specification | open62541 v1.5.11 and this library |
|---|---|---|
| `ECC_curve25519` key material | Policies with authenticated encryption derive no signing key (`L` = EncryptingKey + IV) | A 32 byte signing key is derived in front of the encrypting key (`L` = 32 + 32 + 12). It makes the tags of `Sign` mode; `SignAndEncrypt` uses the encrypting key. |
| `ECC_curve25519` and the SecureChannelEnhancements | Apply to the policies whose profile sets the property (not checked for this policy against Part 7) | Not applied: no ChannelThumbprint, no key chaining, classic session signatures (certificate + nonce) |
| `ECC_curve448` | As `ECC_curve25519` (the hash of its key derivation in the published text could not be checked) | Everything as `ECC_curve25519`, with Ed448 and X448: HKDF-**SHA256**, a 32 byte signing key in front of the encrypting key, no SecureChannelEnhancements |
| Hash of a certificate in a channel bound signature | The CertificateThumbprintAlgorithm of the policy | SHA-256 of the DER encoded leaf certificate |
| ChannelThumbprint | "appending the bytes of the Signature from the first Request to the bytes of the first Response" | Signed data is the response chunk followed by the request signature (the same reading) |
| `SignatureData.algorithm` of the session signatures | empty for the enhanced policies | open62541 sends the policy URI for an X.509 user token signature and ignores the field on receipt; this library sends it empty and ignores it too |

The differences only matter with a third stack that follows the text literally. `ECC_nistP256_AesGcm` and `ECC_nistP256_ChaChaPoly` in `SignAndEncrypt` mode differ from the text in the certificate hash alone (if at all: the thumbprint algorithm of these policies may well be SHA-256). The adapter this library is tested with offers the three policies in `SignAndEncrypt` mode only. `Sign` mode is covered between two instances of this library; against open62541 it was checked once by hand (its client reading from a go-opcua server over each of the three policies) and is not part of the interoperability suite.

### Brainpool and Curve448

| Policy | Application certificate | Signatures | Key agreement (nonce) | Keys | Cipher |
|---|---|---|---|---|---|
| `ECC_brainpoolP256r1` | ECDSA brainpoolP256r1 (or brainpoolP384r1) | ECDSA-SHA256, r‖s | ECDH brainpoolP256r1 (64 bytes x‖y) | HKDF-SHA256 | AES-128-CBC + HMAC-SHA256 |
| `ECC_brainpoolP384r1` | ECDSA brainpoolP384r1 | ECDSA-SHA384, r‖s | ECDH brainpoolP384r1 (96 bytes x‖y) | HKDF-SHA384 | AES-256-CBC + HMAC-SHA384 |
| `ECC_curve448` | Ed448 | Ed448 (pure, empty context, 114 bytes) | X448 (56 bytes) | HKDF-SHA256 | ChaCha20-Poly1305 |

The Brainpool policies are `ECC_nistP256` / `ECC_nistP384` on another curve, `Sign` mode included. `ECC_curve448` is `ECC_curve25519` with Ed448 and X448 (see the table above for where both follow open62541). All three are proven against open62541 v1.5.11 (OpenSSL) in both directions in `SignAndEncrypt` mode, the only mode its adapter offers them in; `Sign` mode is covered between two instances of this library.

**Certificates.** `crypto/x509` refuses certificates with Brainpool keys and cannot verify Ed448 signatures, so the library reads and checks certificates itself wherever it reads one (client and server configuration, endpoint certificates, X.509 user tokens, trust lists):

- `uapolicy.ParseCertificate` / `ParseCertificates` return an `*x509.Certificate` for every key type: a Brainpool key as an `*ecdsa.PublicKey` on its curve (`PublicKeyAlgorithm` ECDSA), an Ed448 key as an `ed448.PublicKey`. Everything else comes from `crypto/x509`; `Raw` and the other raw fields are the original bytes.
- `uapolicy.CreateCertificate` makes certificates with these keys or signed by them (other keys go to `x509.CreateCertificate`); `uapolicy.MarshalPrivateKey` writes any key as PKCS #8. `uapolicy.ParsePrivateKey` reads Brainpool keys in PKCS #8 and SEC 1 and Ed448 keys in PKCS #8, as OpenSSL writes them.
- `uapolicy.CreateCertificateRequest` / `ParseCertificateRequest` / `CheckCertificateRequestSignature` make and check PKCS #10 requests for these keys (CreateSigningRequest of the push model), and `uapolicy.ParseRevocationList` / `CheckRevocationListSignature` read CRLs signed by such CAs (trust lists).
- `uapolicy.ParsePFX` / `EncodePFX` read and write PKCS #12 (PFX) files with any of these keys: PBES2 (PBKDF2, AES-CBC), the PKCS #12 PBEs (3DES, RC2) and the SHA-1 / SHA-2 MAC, or PBMAC1, in DER or BER (indefinite lengths and constructed OCTET STRINGs, as Java keytool and older tools write them). RC4 and the public-key integrity and privacy modes are refused on purpose: RC4 is broken and the public-key modes are not used by OPC UA tools; they are not gaps. Reading a file is bounded: at most 1 MiB, 10 000 000 iterations per key derivation, a PBMAC1 key length of at most the block size of its HMAC, and 20 000 000 for the work of all key derivations together, where a derivation counts its iterations times the blocks of hash output it derives.
- `uapolicy.VerifyCertificate` verifies a chain. Without Ed448 signatures that is `crypto/x509`, Brainpool keys included. A chain in which a certificate is signed with Ed448 is built by the library against the trusted certificates only (`TrustedCertificates`, `WithClientCertificateTrustList`; not the system roots, which carry no Ed448 keys), with this subset of RFC 5280 §6.1: validity period; no unknown critical extension; every issuer a CA by basicConstraints, with keyCertSign if it has a key usage, and within its path length; issuer and subject names equal byte for byte; authority and subject key identifiers equal where both are present; at most 8 certificates. The search for a path verifies each signature once per certificate and issuer key, at most 100 signatures in all (the bound `crypto/x509` applies), and looks at no more than 10000 issuer candidates; duplicate intermediates are ignored. A chain that needs more is refused. A CA with name constraints is refused on such a path, and so is a certificate signature with SHA-1 or MD5 (`crypto/x509` accepts none either); policy constraints are not evaluated: keep such CAs out of chains with Ed448 signatures. The chains without Ed448 signatures are those of `crypto/x509`, whatever other certificates come with them.

The parsers are fuzzed (`uapolicy/x509_fuzz_test.go`).

**Libraries, and what they cost.** The library does no curve arithmetic of its own.

- *Ed448 and X448* come from `github.com/cloudflare/circl` (`sign/ed448`, `dh/x448`): constant time, maintained, checked here against the RFC 8032 and RFC 7748 vectors. A peer's X448 key that gives an all-zero shared secret (a low order point) is refused.
- *Brainpool* has no implementation in the Go standard library, `golang.org/x/crypto` or circl. It comes from `github.com/ProtonMail/go-crypto/brainpool`, the maintained fork of `ebfe/brainpool` that ProtonMail's OpenPGP implementation uses. It maps the curves to `elliptic.Curve` through their isomorphic twists with a = −3; signatures and key agreements then run through the generic code `crypto/ecdsa` and `crypto/elliptic` keep for such curves. That code works with `math/big` and is **not constant time**, unlike the NIST curves of the standard library and unlike open62541 (OpenSSL) and the .NET stack (the operating system's providers). The alternatives were worse: curve arithmetic of our own (the most error-prone code in a stack, without review) or cgo bindings to OpenSSL (the library is pure Go). The RFC 7027 vectors are checked.

  What can leak is timing, to someone who can make and time many operations with the same secret:
  - *The application instance key* signs every OpenSecureChannel and every CreateSession / ActivateSession. This is where a timing side channel matters: a peer, or an observer on the network, can trigger many signatures and time them.
  - *The ephemeral keys* of the key agreement are used once each, for one SecurityToken or one EccEncryptedSecret, which leaves little to accumulate.
  - *Verification* handles public data only.

  So prefer the NIST or the AEAD policies where the peer has them (they rank higher for that reason); keep a Brainpool application key in an HSM or another `crypto.Signer` with a constant time implementation (the library only calls `Sign` on it; the ephemeral keys stay in software); and keep Brainpool endpoints off untrusted networks. Points from a peer are checked to be in range and on the curve before use.

```go
// A Brainpool server identity next to the others; certificate and key as
// OpenSSL writes them.
key, _ := uapolicy.ParsePrivateKey(bpKeyPEM) // PKCS #8 or SEC 1
srv, _ := server.New(
    server.ApplicationIdentity(bpCertDER, key), // a brainpoolP384r1 key serves both Brainpool policies
    server.EnableSecurity("ECC_brainpoolP384r1", ua.MessageSecurityModeSignAndEncrypt),
    server.EnableSecurity("ECC_brainpoolP256r1", ua.MessageSecurityModeSignAndEncrypt),
    // ...
)
```

### Policy Selection

Policies can be specified by short name or full URI:

```go
// Short name (auto-prefixed)
opcua.SecurityPolicy("Basic256Sha256")

// Full URI
opcua.SecurityPolicy("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")
```

List supported policies programmatically:

```go
policies := uapolicy.SupportedPolicies() // []string of full URIs

// Get security level (higher = more secure)
level := uapolicy.SecurityLevel(
    "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
    ua.MessageSecurityModeSignAndEncrypt,
) // Returns uint8
```

---

## TLS for opc.wss and opc.https

The WebSocket (`opc.wss`, Part 6 §7.5) and HTTPS (`opc.https`, Part 6 §7.4)
transports run over TLS. Its certificate is separate from the application
instance certificate (Part 6 §7.5.3): typically one from a web PKI that the
clients already trust for the host name.

- **Server**: `server.TLSConfig(&tls.Config{Certificates: ...})`; without it the
  RSA application instance certificate serves TLS (clients then have to trust
  it for TLS too). `ClientAuth: tls.RequireAndVerifyClientCert` with
  `ClientCAs` requires client TLS certificates.
- **Client**: `opcua.TLSConfig(&tls.Config{RootCAs: pool})` trusts the server's
  TLS certificate; the host name of the endpoint URL must match it.
  `Certificates` presents a client TLS certificate. `opcua.InsecureSkipVerify`
  does not affect TLS.
- TLS 1.2 is the minimum on both sides, whatever the configuration says.

Over opc.wss the secure conversation runs inside TLS as over opc.tcp, with
every policy and mode. Over opc.https there is no secure conversation: TLS is
the only protection of the messages, and the security policy of the endpoint
(sent in the `OPCUA-SecurityPolicy` header) only selects how the client and
server nonces are signed in CreateSession / ActivateSession. "The SecurityMode is
set to Sign unless the SecurityPolicy is None; in this case the SecurityMode shall
be set to None" (Part 6 §7.4.1): so it is for the endpoints and the sessions of
opc.https. Which policies are offered there, and which operations work, is in
[opc.https and the security mode](#opchttps-and-the-security-mode).
`ECC_nistP256_AesGcm`
and `ECC_nistP256_ChaChaPoly` are not offered over HTTPS: their
SecureChannelEnhancements bind the session signatures to a secure channel
thumbprint that HTTPS does not have (`uasc.HTTPSPolicySupported`). A None endpoint over HTTPS
accepts user names, protected by TLS.

The UserName token policies of opc.https and opc.wss name the security policy
that encrypts the password, as Part 6 §7.4.1 asks over HTTPS ("If a
UserIdentityToken is to be encrypted, it shall be explicitly specified in the
UserTokenPolicy"): a secured opc.https endpoint names its own policy, and a None
endpoint of either transport names the enabled RSA policy with the highest
security level whose certificate the endpoint carries (Part 4 §7.41 allows RSA
token encryption with SecurityMode None). Clients such as UA-.NETStandard do not
send a password unencrypted on an endpoint that is not SignAndEncrypt, TLS or
not. Without an enabled RSA policy the password goes in clear text inside TLS.
The UserName policy of an opc.tcp or opc.wss endpoint with the mode Sign names the
policy of the endpoint: "The Server shall specify a SecurityPolicy for the
UserTokenPolicy if the SecureChannel has a SecurityPolicy other than None and the
MessageSecurityMode is not SIGNANDENCRYPT" (Part 4 §7.40.4). With SignAndEncrypt it
leaves the policy to the secure channel, which encrypts the password with the same
policy. §7.40.6 does not ask it for an issued token: the IssuedToken policies of
opc.tcp and opc.wss name none, with the same effect (Table 189). A PolicyId stands
for one token type and one policy, named or not; a token without one has the policy
of its channel. On a None endpoint of opc.tcp `AllowUsernameOnNone` sends the
password in clear text.
The IssuedToken policy of a secured opc.https endpoint names its policy too; on
a None endpoint the token goes in clear text inside TLS.

With the mode Sign a secret is never in clear text ("Invalid configuration shall
be rejected", Part 4 §7.40.4 Table 189): the client refuses a UserName or
IssuedToken policy whose SecurityPolicy is None (`errors.ErrInvalidSecurityConfig`)
and takes the policy of the endpoint for one that names none; the server rejects
the token with `Bad_IdentityTokenInvalid`.

X.509 user token policies of None endpoints (opc.https, opc.wss, or opc.tcp
with `AllowUsernameOnNone`) always name a security policy: the enabled RSA
policy with the highest security level, or the highest ECC one if no RSA
policy is enabled. The client then signs the token with the key of the user
certificate (Part 4 §7.40.5: "Servers should specify a SecurityPolicy for the
UserTokenPolicy if the SecureChannel has a SecurityPolicy of None"). A server
that enables only None offers no certificate tokens on None endpoints, and an
X.509 token whose policy resolves to None is rejected with
`Bad_IdentityTokenRejected`.

The UA JSON mappings (`server.EnableUAJSON`, `opcua.TransportProfile`) have no
secure conversation either. https-uajson (Part 6 §7.4.5) works as https-uabinary:
the same policies, named in the `OPCUA-SecurityPolicy` header, sign the session
nonces. wss-uajson (Part 6 §7.5.2) has no way to name a policy, so it is
offered only with None / None and TLS alone protects the messages; it appears
only when the server enables None / None (or configures no security). Over
both, the None endpoints accept user names, protected by TLS, without
`AllowUsernameOnNone`. The session is identified by the AuthenticationToken in
the RequestHeader (at least 32 random bytes, Part 6 §7.4.1); go-opcua does not
use the HTTP `Authorization: Bearer` header. A server that offers JSON on a
TLS listener that does not require client certificates should therefore
require user authentication.

#### opc.https and the security mode

The security mode of OPC UA and what TLS does are two things: the mode of
opc.https is Sign, or None, and TLS encrypts the messages and protects their
integrity (Part 2 §4.5.2.4 names both for HTTPS). Neither is taken for the other: no
session on opc.https has the mode SignAndEncrypt.

The server offers a policy on opc.https if its mode there is enabled. That is the
policy of this library, not a requirement of OPC UA: a policy that was enabled with
SignAndEncrypt alone does not become one with Sign.

| Modes enabled for the policy (`EnableSecurity`) | On opc.https |
|---|---|
| None (the policy None) | None |
| Sign | Sign |
| Sign and SignAndEncrypt | Sign |
| SignAndEncrypt alone | not offered; a warning in the log names the policy |
| nothing is left for opc.https | `Start` fails with `errors.ErrInvalidSecurityConfig`, which names the endpoints and what to configure |

Add `EnableSecurity(policy, ua.MessageSecurityModeSign)` for the policies opc.https
is to have. That enables Sign for them on opc.tcp and opc.wss too; to have
SignAndEncrypt alone, use opc.tcp or opc.wss instead of opc.https.

### Encrypted channels

Operations that need an encrypted channel, whatever encrypts it, accept SignAndEncrypt
on opc.tcp and opc.wss. They accept a session on opc.https if its policy is not None and
SignAndEncrypt is enabled for that policy too. The server knows it from the listener that ends TLS in
its own process; a header or a URL says nothing about it. A reverse proxy that ends
TLS and opens its own TLS connection to the server sees the messages: it has to be
trusted like the server. The other operations go by the mode.

| Operation | Clause | Requirement | Over opc.https |
|---|---|---|---|
| Read, Write, Browse, Call, MonitoredItems and events of Nodes with EncryptionRequired | Part 3 §8.56 | a SecureChannel that encrypts all messages | yes ¹ |
| Nodes with SigningRequired | Part 3 §8.56 | a SecureChannel that digitally signs all messages | yes, with the mode Sign ²; no with the policy None |
| ServerConfiguration, its CertificateGroups and TrustLists: all Methods, reading a TrustList included | Part 12 §7.4, §7.10.5, §7.10.10; this library for the others | encrypted channel | yes ¹ |
| RoleSet and Role Methods, Writes of ApplicationsExclude and EndpointsExclude | Part 18 §4.4.1, §4.2.2, §4.4.5 to §4.4.10 | encrypted channel | yes ¹ |
| KeyCredential CreateCredential, GetEncryptingKey, UpdateCredential, DeleteCredential | Part 12 §8.6.3, §8.6.6 to §8.6.8 | encrypted SecureChannel | yes ¹ |
| GetSecurityKeys | Part 14 §8.3.2 | encryption | yes ¹ |
| SetSecurityKeys | Part 14 §9.1.3.3 | encryption | yes ¹; not where the SecurityKeyServices of the configuration name the SKS, as the caller is identified by the certificate of its channel |
| PubSubConfiguration file: Open in each mode, Read, Write, CloseAndUpdate | none in Part 14 §9.1.3.7; this library | encryption | yes ¹ |
| PubSub configuration Methods (AddConnection, AddWriterGroup, AddReaderGroup, AddDataSetWriter, AddDataSetReader and the others), when an argument has an [inline credential](#inline-credentials) | none in Part 14 §9.1; this library | encryption; without a credential any channel | yes ¹ |
| UAFX EstablishConnections, when its arguments have an inline credential | none in Part 81 §6.2.4; this library | encryption; without a credential any channel | yes ¹ |
| UAFX ConnectionManagerConfiguration file, with an inline credential in what is read or written | none in Part 81 F.3; this library | encryption; without a credential any channel | yes ¹ |
| GetSecurityGroup | none in Part 14 §8.3.3; this library | encryption | yes ¹ |
| SecurityGroups, folders and push targets of an SKS | Part 14 §8.4.2, §8.4.3, §8.5.2, §8.5.3, §8.6.3, §8.7.2 | signed channel | yes, with the mode Sign |
| GDS: StartSigningRequest, StartNewKeyPairRequest, FinishRequest | Part 12 §7.9.3 to §7.9.5 | encrypted SecureChannel; FinishRequest with the application certificate of the channel that made the request (§7.9.5) | no, since v1.57.0: a request is bound to the certificate of its SecureChannel, and a session of opc.https has none (Part 12 §7.2: "The Certificate used to create the SecureChannel is used to determine the identity of the OPC UA Application."), so the GDS refuses these requests there with `Bad_UserAccessDenied` |
| `gds.PullClient` and `gds.Client`: calls of the Methods that need an encrypted channel | Part 12 §7.9.3 to §7.9.5, §7.10.5, §7.10.10, §8.6.3, §8.6.6 to §8.6.8 | encrypted SecureChannel; `gds.ErrNotEncrypted` before anything is sent | yes, with a policy other than None: whether it has SignAndEncrypt enabled is the check of the server |
| GDS: Writes of the TrustLists | Part 12 §7.8.2.2 asks for an authenticated channel; this library | encrypted channel | yes ¹ |
| GDS: the other Methods that need a secured channel | Part 12 §6.5.6 to §6.5.8, §7.9.6 to §7.9.11 | authenticated SecureChannel | yes, with the mode Sign |
| RegisterServer, RegisterServer2 of a discovery server | Part 4 §5.5.5, §5.5.6; this library | an application certificate of the channel | no |
| Keys pulled from an SKS (`sks.EndpointDialer`) | Part 14 §6.2.5.4 Table 40 | SignAndEncrypt | no: opc.tcp or opc.wss |
| Keys pushed by an SKS (`sks.PushDialer`) | Part 14 §8.6.1 | SignAndEncrypt | no: opc.tcp or opc.wss |
| A ConnectionManager and its SKS (`fxcm.RemoteSKS`) | Part 81 §9.3 | SignAndEncrypt | no: opc.tcp or opc.wss |

¹ With a policy other than None that has Sign and SignAndEncrypt enabled. With None,
and with a policy that has Sign alone, `Bad_SecurityModeInsufficient`, as on opc.tcp
and opc.wss with the mode Sign.

² A deliberate interpretation for this transport, not an unambiguous requirement.
Part 3 §8.56 asks for "a SecureChannel which digitally signs all messages", and Part 4
§7.20 says of the mode Sign "All messages are signed but not encrypted", which is the
mode Part 6 §7.4.1 gives opc.https. But there the SecurityPolicy "only affects the algorithms
used for signing the Nonces during the CreateSession / ActivateSession handshake": the
messages after it have no signature of OPC UA, and TLS protects their integrity. This library goes by the
mode: the application of the session proved its key, and no message can be changed on
the way. It does not extend to the policy None, where no application is
authenticated.

The channel of opc.https is one of all clients with its policy, and it authenticates
none of them: that is what ActivateSession does. Every service but those of the
Discovery and Session Service Sets needs an activated session on its channel, and
for a Method call without one TLS does not count as encryption.

## Message Security Modes

Each policy can operate in three modes:

| Mode | Integrity | Confidentiality | Use Case |
|------|-----------|-----------------|----------|
| `MessageSecurityModeNone` | No | No | Trusted networks only |
| `MessageSecurityModeSign` | Yes | No | Tamper detection |
| `MessageSecurityModeSignAndEncrypt` | Yes | Yes | Sensitive data (recommended) |

`MessageSecurityModeNone` can only be used with `SecurityPolicy#None`.

**Replay protection.** In both secure modes the client and the server verify that every chunk they receive follows the one before it (Part 6 §6.7.2.4, including both wrap rules). A chunk that is repeated, missing or out of order is refused with `BadSequenceNumberInvalid` (the AEAD policies refuse it already when the authentication tag is checked) and the channel is given up: the server closes it, a client with `AutoReconnect` opens a new one. Sequence numbers of channels without security are not verified.

---

## Certificate Generation

OPC-UA requires X.509 certificates for secure communication. A server or client can create its own default certificate; the library also includes a certificate generator for testing.

### Default Certificate

`server.WithDefaultCertificate(certFile, keyFile)` and
`opcua.WithDefaultCertificate(certFile, keyFile)` give a server or client
installed without a certificate a valid default ApplicationInstanceCertificate
(ConformanceUnit Security Default ApplicationInstance Certificate). On the
first start `server.New` or `NewClient` creates a self-signed certificate with a new
2048-bit RSA key as OPC 10000-6 §6.2.2 (Table 50) describes it, and writes
both, PEM encoded (the key as PKCS #8 with mode 0600, missing directories with
0700); every later start reads them:

```go
srv, err := server.New(
    server.EndPoint("plc.example", 4840),
    server.ServerName("Pump"),
    server.ManufacturerName("Acme"),
    server.ApplicationURI("urn:acme:pump"), // optional
    server.WithDefaultCertificate("/var/lib/pump/pki/own/certs/pump.pem",
        "/var/lib/pump/pki/own/private/pump.pem"),
    server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
)

c, err := opcua.NewClient(ep.EndpointURL,
    opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
    opcua.TrustList(trustList),
    opcua.ApplicationName("Historian"),
    opcua.ApplicationURI("urn:acme:historian"), // optional
    opcua.WithDefaultCertificate("/var/lib/historian/pki/own/certs/historian.pem",
        "/var/lib/historian/pki/own/private/historian.pem"),
)
```

- **Subject:** CommonName the `ServerName` or `ApplicationName`; Organization the `ManufacturerName` of a server, none for a client (Table 50 says the Organization should be the one that operates the server, which the library does not know; a CA-signed certificate can name it)
- **subjectAltName:** the ApplicationUri (the `ApplicationURI` option, else `urn:<host name>:<name>` as a URN of RFC 8141: the first label of the host name and the percent-encoded `ServerName` or `ApplicationName`), the host names and addresses of a server's endpoints and the host name of the machine
- **keyUsage:** digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment and keyCertSign (self-signed); **extendedKeyUsage:** serverAuth and clientAuth, for a client clientAuth only; **basicConstraints:** cA FALSE; subject and authority key identifiers
- **Validity:** 365 days. `server.New` and `NewClient` fail on a certificate that is not valid now or whose self-signature is not valid (OPC 10000-4 §6.1.3), on a key that does not belong to it, on one file without the other, on a certificate with no URI or several ("exactly one URI", OPC 10000-6 §6.2.2) and on one for another ApplicationUri than the `ApplicationURI` option. They never replace the files, so the identity stays the same across restarts and updates: delete both to have new ones created.

A server configured with `Certificate`, `PrivateKey` or `ApplicationIdentity`, and
a client with a certificate or key option, uses that one; the default is
neither read nor created. The peer trusts a self-signed certificate only once
it is in its trust list: copy the certificate file there (the first connection
of a client is refused and shows it to the server). Replace it
with a CA-signed certificate for production (push management, below, can do
that at run time).

### Test Certificates

Generate self-signed certificates for development:

```go
import (
    "crypto/rsa"
    "crypto/tls"
    "time"
)

// Using the test helper
certPEM, keyPEM, err := GenerateCert(
    []string{"localhost", "myhost.local", "192.168.1.100"},
    2048,                        // RSA key size
    365 * 24 * time.Hour,        // Validity period
)
if err != nil {
    log.Fatal(err)
}

// Write to files
os.WriteFile("cert.pem", certPEM, 0600)
os.WriteFile("key.pem", keyPEM, 0600)
```

Using OpenSSL from the command line. `openssl req -x509` makes a CA
certificate unless told otherwise; an application instance certificate has the
cA flag FALSE and the uses of OPC 10000-6 §6.2.2 Table 50, keyCertSign included
when it is self-signed ([Certificate Usage](#certificate-usage)):

```bash
# Generate a 2048-bit RSA key and self-signed certificate
openssl req -x509 -newkey rsa:2048 \
    -keyout key.pem -out cert.pem \
    -days 365 -nodes \
    -subj "/CN=OPC-UA Test" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,keyCertSign" \
    -addext "extendedKeyUsage=serverAuth,clientAuth" \
    -addext "subjectAltName=URI:urn:otfabric:opcua:client,DNS:localhost"

# 4096-bit keys also work with every RSA policy (Aes256_Sha256_RsaPss etc.)
openssl req -x509 -newkey rsa:4096 \
    -keyout key.pem -out cert.pem \
    -days 365 -nodes \
    -subj "/CN=OPC-UA Test" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,keyCertSign" \
    -addext "extendedKeyUsage=serverAuth,clientAuth" \
    -addext "subjectAltName=URI:urn:otfabric:opcua:client,DNS:localhost"

# For the ECC policies: an ECDSA key on P-256 (ECC_nistP256,
# ECC_nistP256_AesGcm, ECC_nistP256_ChaChaPoly) or P-384 (ECC_nistP384; also
# accepted by the three nistP256 policies). Use secp384r1 for P-384.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout key.pem -out cert.pem \
    -days 365 -nodes \
    -subj "/CN=OPC-UA Test" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature,nonRepudiation,keyCertSign" \
    -addext "subjectAltName=URI:urn:otfabric:opcua:client,DNS:localhost"

# For ECC_curve25519: an Ed25519 key.
openssl req -x509 -newkey ed25519 \
    -keyout key.pem -out cert.pem \
    -days 365 -nodes \
    -subj "/CN=OPC-UA Test" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature,nonRepudiation,keyCertSign" \
    -addext "subjectAltName=URI:urn:otfabric:opcua:client,DNS:localhost"

# For ECC_brainpoolP256r1 / ECC_brainpoolP384r1: an ECDSA key on
# brainpoolP256r1 or brainpoolP384r1 (the latter serves both policies).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:brainpoolP256r1 \
    -keyout key.pem -out cert.pem \
    -days 365 -nodes \
    -subj "/CN=OPC-UA Test" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature,nonRepudiation,keyCertSign" \
    -addext "subjectAltName=URI:urn:otfabric:opcua:client,DNS:localhost"

# For ECC_curve448: an Ed448 key.
openssl req -x509 -newkey ed448 \
    -keyout key.pem -out cert.pem \
    -days 365 -nodes \
    -subj "/CN=OPC-UA Test" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature,nonRepudiation,keyCertSign" \
    -addext "subjectAltName=URI:urn:otfabric:opcua:client,DNS:localhost"
```

### Certificate Requirements

- **Format:** X.509, PEM-encoded files (DER-encoded internally)
- **Key type:** RSA for the RSA policies; ECDSA P-256 or P-384 for the nistP256 / nistP384 ECC policies; ECDSA brainpoolP256r1 or brainpoolP384r1 for the Brainpool policies; Ed25519 for `ECC_curve25519`; Ed448 for `ECC_curve448`
- **Key files:** PKCS #1 (`RSA PRIVATE KEY`), PKCS #8 (`PRIVATE KEY`: RSA, ECDSA, Ed25519, Ed448) or SEC 1 (`EC PRIVATE KEY`, NIST and Brainpool curves), PEM or DER; `uapolicy.ParsePrivateKey` reads all of them
- **Key size:** RSA 2048+ bits for `Basic256Sha256`, `Aes128_Sha256_RsaOaep` and `Aes256_Sha256_RsaPss` (4096 is also accepted)
- **SAN:** Must include an `ApplicationURI` as a URI subject alternative name
- **Key usage:** RSA: `DigitalSignature`, `ContentCommitment` (nonRepudiation), `KeyEncipherment`, `DataEncipherment`. ECC: `DigitalSignature` (an ECC key enciphers nothing). Self-signed: `CertSign` (keyCertSign) too, which does not make it a CA
- **Extended key usage:** `ServerAuth` for a server, `ClientAuth` for a client (RSA; both for a certificate of both)
- **Basic constraints:** cA FALSE; a cA TRUE is accepted only for backward interoperability, see [Certificate Usage](#certificate-usage)

### Production Certificate Management

For production, use a proper PKI infrastructure:

1. **Use a Certificate Authority (CA)** — Don't use self-signed certificates in production
2. **Rotate certificates** before expiration (the library reads certs at connection time)
3. **Secure private keys** — Use file permissions (`0600`), hardware security modules, or vault solutions. On Windows the mode bits this library sets on keys and stores (0600, 0700) have no effect: restrict the directory with its access control list
4. **Include all SANs** — Every hostname and IP the server/client may use
5. **Monitor expiration** — Set up alerts before certificate expiry

### Push Certificate Management

A server with `server.WithPushManagement` (Part 12 §7) is managed at run
time: a client with the SecurityAdmin role (package `gds`) replaces the trust
list and the application instance certificate. Its trust list then decides
which client application certificates new channels and sessions accept —
issuer certificates complete chains, every CA needs a current CRL
([below](#validating-client-certificates-server)), rejected certificates are
listed by GetRejectedList.

- **Who may manage it.** The methods are refused on channels that are not
  [encrypted](#opchttps-and-the-security-mode) (`Bad_SecurityModeInsufficient`,
  Part 12 §7.4) and to sessions without the
  SecurityAdmin role (`Bad_UserAccessDenied`, Part 12 §7.2); grant the role
  with `WithRoleMapper` to an authenticated user only. `PushManagement.Authorizer`
  is a delegated decision: it replaces the check of the SecurityAdmin role in the
  methods, not that of the channel, and it is asked only for the calls that the
  RolePermissions of the methods allow. Namespace 0 gives the standard methods
  RolePermissions for SecurityAdmin alone, and from v1.50.0 the server gives GetCertificates,
  CreateSelfSignedCertificate and DeleteCertificate, which it adds, the same,
  unless they have RolePermissions or namespace 0 has DefaultRolePermissions. An
  Authorizer that lets another Role manage certificates needs that Role in the
  RolePermissions of the methods as well
  ([what to configure](#rolepermissions-what-to-configure)).
- **The first trust list** must trust the manager's certificate (or its CA,
  with its CRL), or nobody can connect securely to change it.
- **Every trust list needs the CRLs of its CAs.** One that is pushed without
  them is accepted ("All suppressible errors shall be ignored", Part 12
  §7.8.2.5) and applied, and then refuses the clients of those CAs, the
  manager among them: it gets the response of ApplyChanges, its channel is
  closed and it cannot connect again. "Note that some Clients may not be able
  to reconnect because they are no longer trusted" (§7.10.9). The same when the
  CRLs expire before new ones are pushed. Keep a second manager with a
  self-signed certificate in the list, or another way to the server's
  configuration. A server that pulls its trust lists from a GDS passes them to
  `Server.SetGroupTrustList`.
- **Changes are transactional**: they take effect at ApplyChanges, so a
  half-written trust list never validates a channel. A new application trust
  list is applied to the open channels too: those whose client certificate it
  does not accept are closed ([below](#certificates-of-open-connections)).
  The others stay up, and keep the server certificate they were opened with.
- **Limits.** CloseAndUpdate checks every certificate and CRL, accepts only
  CRLs signed by a CA of the lists, in a group of application instance
  certificates only certificates that are valid with the new list but for the
  suppressible errors (Part 12 §7.8.2.5, so does AddCertificate), at most 1024 entries and
  `MaxTrustListSize` bytes.
- **Certificate usage.** From v1.52.0 CloseAndUpdate, AddCertificate (also of
  `ServeTrustList` objects with the Purpose ApplicationCertificateType) and
  UpdateCertificate check the uses of each certificate, the step Certificate
  Usage of Part 4 §6.1.3 Table 100. An application instance certificate needs
  the keyUsage of Part 6 §6.2.2 Table 50: RSA digitalSignature,
  nonRepudiation, keyEncipherment and dataEncipherment; ECC digitalSignature;
  self-signed also keyCertSign; and an RSA one the extendedKeyUsage serverAuth
  or clientAuth (serverAuth for the server's own certificate;
  anyExtendedKeyUsage too). A CA certificate needs keyCertSign and cRLSign
  (Table 52 with RFC 5280 §4.2.1.3). "This error may be suppressed unless the
  Certificate indicates that the usage is mandatory": a critical extension that
  lacks a use refuses the certificate with `Bad_CertificateUseNotAllowed`
  (`Bad_CertificateIssuerUseNotAllowed` for an issuer in its chain), as does a
  CA keyUsage without keyCertSign (RFC 5280 §6.1.4 (n)); a non-critical
  extension that lacks one, or a missing extension, is ignored as Part 12
  demands, logged at Warn and audited as an AuditCertificateMismatchEventType
  with Status TRUE. `crypto/x509` marks keyUsage critical: a certificate made
  with Go that lacks a bit is refused. User and HTTPS groups are not checked
  (Part 12: "the validation rules are not defined"; Table 51 has no keyUsage).
  The SecureChannel of the server does not check the uses of client
  certificates.
- **Persistence** is opt in (`PushManagement.Store`): without a store the
  server writes no files, and keys pushed with UpdateCertificate stay in
  memory. `pushstore.OpenDir` (package `server/pushstore`) keeps the trust
  lists, certificates and keys of every group in a directory of its own and
  `server.New` restores them:
  - **Atomic.** Each ApplyChanges and ResetToServerDefaults is one write
    (`CertificateBatchStore`); an ApplyChanges whose write fails is
    `Bad_InternalError`, applies nothing and discards its transaction ("If
    any errors are found then all changes are discarded", Part 12 §7.10.2).
    A write with an unknown outcome (a failed rename or directory fsync)
    fences the store until `Settle`, which the next write runs first: it
    writes the state before the failed write back if that write landed, so
    a restart never brings back changes the server did not apply, nor a part
    of one. A crash before `Settle` restarts with the state before or after
    the write, never a mix.
  - **Files.** The directory is created 0700 and its files (a lock file and
    one data file, `state`, with a CRC-32C) 0600; a directory the group or
    others may write is refused. One process owns it (an exclusive lock).
  - **Keys** are stored as unencrypted PKCS #8 DER (`uapolicy.MarshalPrivateKey`:
    RSA, ECDSA on the NIST and Brainpool curves, Ed25519, Ed448), protected
    by the file permissions. For encryption at rest, wrap the `fxstore.Store`
    passed to `pushstore.Open`. A key that cannot be exported (a hardware
    module) cannot be stored: ApplyChanges fails with it.
  - **Fail closed.** A data file that does not decode, a stored trust list or
    certificate that is not valid, a key that does not match its certificate,
    or a store of another owner (its ApplicationUri) fails `server.New`: the
    server does not start with a trust list other than the one it was given.
    ResetToServerDefaults empties the store.
  - The interfaces of earlier versions (`CertificateStore`,
    `CertificateGroupStore`, `CertificateDeleteStore`) still work; they get
    one call per trust list and certificate, so a failure part-way leaves the
    earlier ones stored.
- **Three groups, three trust lists.** The DefaultApplicationGroup trust list
  validates client application certificates, the DefaultUserTokenGroup one
  X.509 user identity tokens (before a `WithX509UserValidator` is asked), and
  the DefaultHttpsGroup one TLS client certificates of the opc.https / opc.wss
  endpoints when `HTTPSClientCertificates` asks for them, on every connection,
  resumed ones included, and again when the list changes: the connections it no
  longer accepts are closed once their requests are answered (at most 5 seconds),
  and an opc.https request on one of them gets the HTTP status 403. The HTTPS
  group certificate is the TLS certificate; it is swapped at ApplyChanges without
  a restart.
- **PFX private keys** carry no password in Part 12: the server asks
  `PushManagement.PFXPassword`. A wrong password is `Bad_NotSupported`, as any
  PrivateKey that is not valid (Part 12 §7.10.5); a key that is not the one of
  the certificate is `Bad_SecurityChecksFailed`.
- **TransactionDiagnostics** are readable by SecurityAdmin sessions only.
  ResetToServerDefaults restores the trust lists and certificates the server
  started with and is refused (`Bad_TransactionPending`) while another
  session has a transaction. It announces SHUTDOWN_4 (Part 12 §7.10.13); the
  application restarts the server (`PushManagement.OnReset`).
- **Alarms.** `PushManagement.Alarms` raises CertificateExpired before a group
  certificate expires and TrustListOutOfDate when a trust list has not been
  updated for `TrustListUpdateFrequency`.

### Approving GDS certificate requests

A GDS (package `gds/gdsserver`) issues a certificate for a request that its
CertificateAuthority approved (Part 12 §7.9.5): `GDS.Requests` lists the requests
with the host names, IP addresses and subject the certificate gets, and
`GDS.ApproveRequest` approves or rejects one. FinishRequest returns
`Bad_NothingToDo` until then. What the certificate gets is fixed when the request is
made; a later UpdateApplication does not change what is issued.

`Config.AutoApprove` approves renewals and nothing else. A request is approved at
once when the application has a certificate that:

- was issued by this GDS for a request that `GDS.ApproveRequest` approved, or that
  AutoApprove approved this way (`IssuedCertificate.Approval` records which);
- is of the same certificate group and certificate type;
- is neither revoked (RevokeCertificate, UnregisterApplication, or on the CRL of its
  CA) nor expired;
- carries the ApplicationUri, the subject and every host name and IP address of the
  new certificate.

Every other request waits for `GDS.ApproveRequest`, whoever makes it, a
CertificateAuthorityAdmin too:

- the first request of an application;
- a request for a host name or IP address that no such certificate carries,
  including names the application gave itself: an application may change its
  DiscoveryUrls (Part 12 §6.5.7), and discovery information is no authorization
  for a certificate;
- another subject, another certificate type, or the other certificate group.

FinishRequest is bound to the client: "the Client Certificate shall be the same as
the one used to call StartSigningRequest or StartNewKeyPairRequest" (Part 12
§7.9.5). The GDS records the SHA-256 digest of the application certificate of the
SecureChannel that makes a request (`Request.ClientCertificateHash`) and refuses
FinishRequest over another certificate, or over none, with `Bad_UserAccessDenied`,
before the request changes and before a certificate or key is returned. The
request stays; the client that made it finishes it, also on a new Session over the
same certificate. Requests stored before v1.57.0 record no certificate and are
refused: make them again. A session of opc.https, which has no certificate of its
SecureChannel, makes no request.

An application manages itself (ApplicationSelfAdmin, Part 12 §7.2) with a
certificate the GDS issued to it and did not revoke, or with one the GDS did not
issue that `Config.SelfAdmin` accepts. A certificate the GDS issued to the
application and revoked, or that a CA of the GDS revoked, never does:
`Config.SelfAdmin` is not asked about it.

Certificates issued before v1.50.0 do not record how they were approved and
authorize nothing, and requests approved before v1.50.0 wait for approval again.
After one approval of an application's request its renewals are approved again. A
`Store` other than `MemoryStore` and `FileStore` keeps `Request.Approval`,
`Request.ApplicationURI`, `Request.ApplicationName`, `Request.ClientCertificateHash`
and `IssuedCertificate.Approval`; one that loses them makes the GDS hold requests,
never approve more, and FinishRequest refuse the requests that lost their
certificate.

### Inline credentials

The password of a broker may be in the properties of a PubSub configuration. It is better
kept out of it ([credentials of a broker](pubsub.md#credentials-of-a-broker)); where it is
in it, it goes over encrypted channels only, and into no event, log or error.

What counts as a credential, at any depth of the arguments of a Method or the structures of
a file:

- a KeyValuePair whose key contains `password` or `secret`, in upper or lower case, and
  that has a value that is not null. A user name alone is none, and neither is the null
  value that the Variables show for a password;
- a NetworkAddressUrlDataType whose URL has a password in its user information (no
  transport of this module uses one);
- a body of an ExtensionObject that the library has no structure for, or of an encoding it
  does not read, that has the text `password` or `secret` in it.

The properties of a FieldMetaData are none: a Publisher sends them to everybody. OPC UA
names no Property for a credential, so one under another key, or in a Variable value, is
not recognised.

- **Server.** A request with one over a channel that is not [encrypted](#encrypted-channels)
  is `Bad_SecurityModeInsufficient`, and nothing is changed: the PubSub configuration
  Methods, UAFX EstablishConnections, and the ConnectionManagerConfiguration file. For the
  latter the channels of all calls of the Session count while it has a handle: what was
  written over another channel is not applied. The same configuration without a credential
  works over any channel. The PubSubConfiguration file needs encryption
  [in any case](#pubsub-configuration-file), as do the KeyCredential Methods and
  SetSecurityKeys, whose clauses ask for it.
- **Client.** A refusal of the server comes after the password was on the wire. So the
  functions of this module refuse before anything is encoded, with
  `uamethod.ErrNotEncrypted` (`Bad_SecurityModeInsufficient`): `uamethod` (the Call
  functions and `Method.Call`; UpdateCredential and SetSecurityKeys always), `remote.Client`,
  `sks.SetSecurityKeys`, `uafx.EstablishConnections` and the runs of a `fxcm.Manager`. They
  ask the client: `opcua.Client.ChannelEncrypted`. A type that wraps a client, and a
  `fxcm.Session` of another Dialer, needs that method (`fxcm.EncryptedSession`); without it
  the channel counts as not encrypted. `opcua.Client.Call` sends what it is given.
- **Events and logs.** Audit events of Methods, also of refused calls, and the Events of a
  `fxcm.Observer` have null values for them, and URLs without the password. Arguments that
  cannot be decoded and may have one are null.

All of it is a policy of this library for the configuration Methods and files: Part 14
§9.1 and Part 81 §6.2.4 do not ask for encryption.

### PubSub configuration file

The PubSubConfiguration file of a server (Part 14 §9.1.3.7) has the configuration as
the runtime has it. The inline credentials of a broker, such as the `password` of the
ConnectionProperties, are in it in clear, as a client that reads the file, changes it and
writes it back would lose them otherwise.

- **Channel.** Open in each mode, Read, Write and CloseAndUpdate need an [encrypted
  channel](#encrypted-channels), else `Bad_SecurityModeInsufficient`; nothing turns
  that off. It is a policy of this library: Part 14 §9.1.3.7.1 defines the access through
  FileType and does not ask for it. Each call is checked, not Open alone.
- **Rights.** The RolePermissions of the Methods and `server.WithPubSubAuthorizer` decide
  who reads and writes, and a handle is of the session that opened it. Encryption does not
  replace them: to exclude users from reading, set the RolePermissions of Open and Read, or
  refuse them in the Authorizer.
- **Close.** A session can close its handle whatever its channel and whatever the Authorizer
  says now, and its end releases its handles and its reserved ids.
- **Preferred: no inline credentials.** The ResourceUri of the transport settings lets the
  transport "look up a configured key from the corresponding
  KeyCredentialConfigurationType instance" (Part 14 §6.4.2.2.1): `server.WithKeyCredentials`
  and `server.WithManagedKeyCredentials`. The file then has the ResourceUri alone
  ([pubsub.md](pubsub.md#credentials-of-a-broker)).

### PubSub configuration store

`server.WithPubSubStore` with `server/pubsubstore` writes the PubSub
configuration of the server to disk (Part 14 §9.1.2):

- **Secrets.** The records hold the configuration as the runtime has it,
  ConnectionProperties, GroupProperties, DataSetWriterProperties and
  DataSetReaderProperties included: the broker password of an MQTT or AMQP
  connection, which the address space shows as null, is in them in clear
  (Part 14 §6.2.2: properties "may contain information that should not be
  visible outside the configuration tools"), and so are the
  ConfigurationProperties. SecurityGroups, their keys and the
  PubSubKeyPushTargets are not in the records, nor are the KeyCredentials of
  `server.WithKeyCredentials`, which keep a password out of the configuration.
  With `server.WithManagedKeyCredentials` a SecurityAdmin sets them over an
  encrypted channel (OPC 10000-12 §8.6), with a key of the server for the secret
  itself if it likes (GetEncryptingKey, §8.6.6); the `save` function of the application
  gets the secrets and protects them where it keeps them
  ([pubsub.md](pubsub.md#credentials-of-a-broker)).
- **Files.** `pubsubstore.OpenDir` creates its directory 0700 and its files
  0600 (`fxstore.FileStore`), refuses a directory the group or others may
  write, and holds an exclusive lock on it. For encryption at rest, pass
  `pubsubstore.Open` an `fxstore.Store` that encrypts.
- **Restarts.** A restored WriterGroup, ReaderGroup or DataSetReader with a
  SecurityMode above None gates its SecurityGroup
  (`pubsub.PubSub.GateSecurityGroup`): it neither secures nor accepts
  messages until a key newer than the restart is current (Part 14 §7.2.3,
  §7.2.4.4.3), so that a key in use before the restart is not used again.
  A SecurityGroup whose key never changes (static keys of the application)
  therefore stays closed after a restore: it needs a key source that
  rotates, such as an SKS.
- **Integrity.** A record that does not decode, a configuration that is not
  valid, or a store of another `Owner` fails `Open`; the server does not start
  on a configuration it cannot restore completely.

---

### SKS store

`pubsub/sksstore` (docs/pubsub.md, SKS persistence) writes the SecurityGroups
and push targets of a Security Key Service to disk:

- **Secrets.** The records have no keys and no identities: the configuration
  of the SecurityGroups, their last SecurityTokenId, and the ApplicationUri,
  EndpointUrl, SecurityPolicyUri, UserTokenType, periods and SecurityGroups
  of the push targets, with the instances of those. The keys are made again at every start. The
  GroupProperties and PushTargetProperties are stored as they were given.
- **Roles.** The RolePermissions of a SecurityGroup are restored with the URIs
  of their namespaces (`sksstore.Options.Namespaces`) or not at all.
- **Instances.** A push target is connected again to the SecurityGroups it was
  connected to, not to one that was added later with the id of one of them.
  Records of v1.43.0 have no instances: those SecurityGroups are the same until
  they are added again.
- **Files.** `sksstore.OpenDir` creates its directory 0700 and its files 0600
  (`fxstore.FileStore`), refuses a directory the group or others may write,
  and holds an exclusive lock on it. Who can write it decides which servers
  get the keys.
- **Integrity.** A record that does not decode, a SecurityGroup or push target
  that is not valid, or a store of another `Owner` fails the start.
- **Rollback.** A directory restored from a backup brings back removed
  SecurityGroups and push targets, and SecurityTokenIds that were used
  before, with other keys.

---

### PubSub keys of a ConnectionManager

With `fxcm.Options.SecurityKeyServer` a ConnectionManager adds the
SecurityGroups of its sets to an SKS, and AutomationComponents with
`fxserver.ConnectionOptions.SecurityKeys` pull their keys from it
(docs/uafx.md, The SecurityKeyServer of a set).

- **Channels.** Both sides talk to the SKS over SignAndEncrypt only
  (Part 81 §9.3; Part 14 §6.2.5.4 Table 40), with the SecurityPolicyUri of
  the set, and check the ServerUri of the set against the ApplicationUri of
  the SKS endpoint (`Bad_ServerUriInvalid`). `sks.EndpointDialer` for an SKS
  without an ApplicationUri connects to the host of its URL and wants a
  certificate for that host (`Bad_CertificateHostNameInvalid`), since
  GetEndpoints is not secured. Their `Options` must trust the
  certificate of the SKS like any client.
- **Identities.** The ConnectionManager's session (`fxcm.RemoteSKS.Dialer`)
  calls AddSecurityGroup, GetSecurityGroup and RemoveSecurityGroup, and for
  the push model AddPushTarget, ConnectSecurityGroups,
  DisconnectSecurityGroups and RemovePushTarget; the
  AutomationComponents' (`sks.EndpointDialer`) call GetSecurityKeys. A
  go-opcua SKS decides both with the Authorizer of its KeyService
  (`security.DefaultAuthorizer` denies anonymous callers): give the
  ConnectionManager an identity that may configure SecurityGroups and the
  AutomationComponents one that may only get keys, with an Authorizer
  that tells them apart.
- **Ownership.** The ConnectionManager removes only the SecurityGroups it
  added; one the SKS had before stays. So it is with push targets and the
  SecurityGroups connected to them. Its record of them is in its Store
  (`sks/` and `push/` records): protect the Store like its other records.
- **Push targets.** With UsePushModel the ConnectionManager makes the SKS
  connect to the EndpointUrls the set names and push keys to them: who can
  edit a set decides where the keys of its SecurityGroups go. The SKS
  checks the ApplicationUri of a target against its certificate.

### PubSub keys pushed by an SKS

`security.KeyPusher` sends the keys of SecurityGroups to the push targets
they are connected to ([pubsub.md](pubsub.md#push-model); Part 14 §8.6).

- **Who may configure it.** Connecting a SecurityGroup to a push target
  sends its keys to that Server, so it is as sensitive as GetSecurityKeys.
  The Methods need at least a signed channel (`Bad_SecurityModeInsufficient`;
  §8.6.3 to §8.7.3) and the Authorizer of the KeyService: operations
  `OpConfigurePushTargets`, and `OpConnectSecurityGroup` and
  `OpDisconnectSecurityGroup` for each SecurityGroup. The default Authorizer
  allows every user that is not anonymous; use
  `security.RequireRoles(ua.RoleSecurityKeyServerAdmin.NodeID())`, the Role
  of §8.8, or an Authorizer of your own. The
  Methods have the RolePermissions of AddPushTarget
  (SecurityKeyServerAdmin) on every Object, which the server checks before
  the Authorizer. The same holds for the Methods
  of SecurityGroups and their folders (§8.4, §8.5; operations
  `OpAddSecurityGroup`, `OpRemoveSecurityGroup`,
  `OpConfigureSecurityGroupFolders`, `OpInvalidateKeys`,
  `OpForceKeyRotation`), which carry no keys and run over a signed channel
  too. CloseAndUpdate of the PubSubConfiguration file changes SecurityGroups
  and push targets with the same demands for each element
  ([pubsub.md](pubsub.md#securitygroups-and-push-targets)); the file has no
  keys and no identities. To exclude an application that has the keys, remove its access and
  call InvalidateKeys ([pubsub.md](pubsub.md#security)).
- **The target.** `sks.PushDialer` connects over SignAndEncrypt with the
  SecurityPolicyUri of the target only, and fails with
  `Bad_ServerUriInvalid` when the endpoint has another ApplicationUri; the
  client then checks the certificate of the target, its trust and its
  ApplicationUri, so `Options` must trust the targets and no other Server.
  AddPushTarget makes the SKS connect to the EndpointUrl it is given.
- **The identity of the SKS.** With the UserTokenType Anonymous, the default,
  "authorization is accomplished in this case with the application identity
  of the SKS" (§8.6.1). A go-opcua target authorizes that with the Role
  SecurityKeyServerPush (§8.8): `server.WithRoleManagement`, the Role with
  the Application of the SKS and the Identity Anonymous, and
  `server.SKSAuthorizer(security.RequireRoles(ua.RoleSecurityKeyServerPush.NodeID()))`;
  the default Authorizer denies anonymous callers. For another type,
  `PushDialer.Credentials` gives the identity.
- **The SKS a target takes keys from** is the application whose ApplicationUri
  the SecurityKeyServices of the groups and readers with the SecurityGroupId
  name (§9.1.3.3), compared with the client certificate of the secure
  channel; another caller is `Bad_UserAccessDenied`, whatever the Authorizer
  says. A target without a PubSub runtime (`WithPubSub`) and without
  `server.SKSConfiguration` has no configuration to compare with: there the
  Authorizer alone decides ([pubsub.md](pubsub.md#pushed-keys)).
- **The keys** are in no log, event, error or Variable. The copies made for
  a push are cleared after it.

## Authentication Modes

Three authentication modes determine how clients identify themselves to the server:

### Anonymous

No credentials required. Use when the secure channel provides sufficient trust.

```go
// Client
c, _ := opcua.NewClient(endpoint,
    opcua.AuthAnonymous(),
    opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous), // ep from SelectEndpoint
    opcua.Certificate(cert),
    opcua.PrivateKey(key),
    opcua.TrustedCertificates(serverCA),
)

// Server
s, err := server.New(
    server.EnableAuthMode(ua.UserTokenTypeAnonymous),
    server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
    server.Certificate(certBytes),
    server.PrivateKey(privateKey),
)
```

### Username/Password

Traditional credential-based authentication. **Always use with encryption** — passwords are transmitted after the secure channel is established.

The password is encrypted with the security policy of the UserTokenPolicy, or of the SecureChannel if the token policy names none (Part 4 §7.40.4, Table 189), also when the channel encrypts. The server refuses one in clear text unless that policy is None; the client does not send one in clear text over a channel with mode Sign.

With an RSA policy a password of at most 64 bytes is in the legacy format (Part 4 §7.40.2.2), a longer one is an `RsaEncryptedSecret` (§7.40.4, §7.40.2.4). The server also accepts a longer one in the legacy format, up to 16 blocks of the RSA key (a limit of this server: 3 KiB with a 2048 bit key). It refuses a legacy secret followed by padding that is not zero, as §7.40.2.2 asks; `server.AllowInvalidUserTokenPadding()` accepts it, for a client that cannot do better. The specification has no other limit for passwords and issued tokens: the sizes of messages and ByteStrings bound them, and the key data of an `EncryptedSecret` is bounded before any of it is decrypted.

```go
// Client
c, _ := opcua.NewClient(endpoint,
    opcua.AuthUsername("operator", "s3cret"),
    opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeUserName), // ep from SelectEndpoint
    opcua.Certificate(cert),
    opcua.PrivateKey(key),
    opcua.TrustedCertificates(serverCA),
)

// Server
s, err := server.New(
    server.EnableAuthMode(ua.UserTokenTypeUserName),
    server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
    server.Certificate(certBytes),
    server.PrivateKey(privateKey),
)
```

### Certificate-Based

Client presents a certificate for authentication, separate from the secure channel certificate. It proves that it holds the key of the certificate with a UserTokenSignature; on None endpoints the token policy names the security policy for it (see [TLS for opc.wss and opc.https](#tls-for-opcwss-and-opchttps)).

```go
// Client
c, _ := opcua.NewClient(endpoint,
    opcua.AuthCertificate(clientCert),
    opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeCertificate), // ep from SelectEndpoint
    opcua.Certificate(cert),
    opcua.PrivateKey(key),
    opcua.TrustedCertificates(serverCA),
)

// Server
s, err := server.New(
    server.EnableAuthMode(ua.UserTokenTypeCertificate),
    server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
    server.Certificate(certBytes),
    server.PrivateKey(privateKey),
)
```

### Issued Tokens

The client presents a token from an Authorization Service (`opcua.AuthIssuedToken`, `opcua.AuthIssuedTokenSource`); the server accepts it only through `server.WithIssuedTokenValidator`. The IssuedToken UserTokenPolicy tells clients which kind of token the server takes: its IssuedTokenType is a URI, `server.IssuedTokenTypeJWT` for JSON Web Tokens (Part 6 §6.5.2.2), and its IssuerEndpointUrl depends on the Authorization Service, for a JWT a JSON object with the fields of Part 6 §6.5.2.2 (Part 4 §7.41). Set both with `server.WithIssuedTokenPolicy`; without it both are empty.

The ClientUserId of an issued token is "a string that represents the owner of the token" (Part 5 §6.4.3). For a JWT, announced with `IssuedTokenTypeJWT`, the server takes the `iss` claim concatenated with the `sub` claim, or `sub` without an `iss`; `server.WithIssuedTokenOwner` gives the owner of any other token, or another owner of a JWT. The audit events and the session diagnostics report it as the ClientUserId. A session moves to another SecureChannel (Part 4 §5.7.3.1), and its subscriptions to another session (§5.14.7.1), with another token of the same owner, such as a refreshed JWT. A token whose owner the server does not know is of the same user as the very same token only.

The token is encrypted when the security policy that applies, that of the UserTokenPolicy or of the SecureChannel, is not None (Part 4 §7.40.6): as an `RsaEncryptedSecret` under an RSA policy (§7.40.2.4), also with mode SignAndEncrypt, and as an `EccEncryptedSecret` under an ECC policy. It is bound to the nonce of the session; the server refuses any other form. The validator gets the token of the issuer. Neither format of issued tokens has been tested against another stack.

The validator checks the signature, the audience and the other claims. The server itself refuses a token that has expired, and a JWT whose `cnf` claim names another client certificate than that of the SecureChannel (Part 6 §6.5.2.3).

**Expiration.** When the token of a session expires, the session goes on as an anonymous one, with the roles of an anonymous user and its MonitoredItems re-evaluated, or is closed if its endpoint does not offer the Anonymous token (Part 4 §7.40.6; §7.40.5 for the certificate of an X.509 user token). It happens within a second, or the time of `server.WithIdentityExpiryDelay` later. The expiration is the `exp` claim of a JWT announced with `IssuedTokenTypeJWT`, or what `server.WithIssuedTokenExpiry` returns; without either an issued token does not expire.

**Renewal.** "Clients should renew the token with ActivateSession before the expiration time" (Part 4 §7.40.6; Part 6 §6.5.2.3). A client with `opcua.AuthIssuedTokenSource` does so: it asks the source of the application for the token of each ActivateSession (Connect, every reconnect, `Client.ActivateSession`) and, while connected, for a new one when three quarters of the time to the expiration the source named are over. When the source fails, has the same token still or the server refuses the new one, the session keeps its identity and the client tries again, after a quarter of the time left (at least a second, at most 30), also after the expiration. A renewal and a reconnect wait for the source for the `RequestTimeout`; Connect and ActivateSession until their context ends; Close does not wait. The client logs neither the token nor the error of the source: Connect returns an error that has it in its chain, not in its text. Where the server refused a token that an ECC policy protects, the ephemeral key of the session is spent; the client uses the one the refusal brings (Part 6 §6.8.2: which key the response brings does not depend on its result; a go-opcua server returns one), or renews the session again only after a reconnect. A client with `opcua.AuthIssuedToken` has one token for its lifetime.

```go
c, err := opcua.NewClient(url,
    opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeIssuedToken),
    opcua.AuthIssuedTokenSource(func(ctx context.Context) ([]byte, time.Time, error) {
        tok, err := oauth.Token(ctx) // the application's OAuth2 client
        if err != nil {
            return nil, time.Time{}, err
        }
        return []byte(tok.AccessToken), tok.Expiry, nil
    }),
)
```

```go
s, err := server.New(
    server.EnableAuthMode(ua.UserTokenTypeIssuedToken),
    server.WithIssuedTokenValidator(checkJWT),
    server.WithIssuedTokenPolicy(server.IssuedTokenTypeJWT, issuerJSON),
    server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
)
```

---

## Common Security Configurations

### Development (No Security)

For local development and testing only: nothing is signed, nothing is encrypted, and
neither side is authenticated.

```go
// Client
c, err := opcua.NewClient("opc.tcp://localhost:4840",
    opcua.InsecureNoSecurity(),
    opcua.AuthAnonymous(),
)

// Server
s, err := server.New(
    server.EndPoint("localhost", 4840),
    server.InsecureNoSecurity(),
    server.EnableAuthMode(ua.UserTokenTypeAnonymous),
)
```

### Internal Network (Signed)

For trusted networks where you want tamper detection without encryption overhead.
The client needs the certificate of the server, which `SecurityFromEndpoint` takes
from the endpoint (`opcua.RemoteCertificate` gives it by hand), and a trust list that
it ends in:

```go
endpoints, err := opcua.GetEndpoints(ctx, endpoint)
if err != nil {
    return err
}
ep, err := opcua.SelectEndpoint(endpoints, "Basic256Sha256", ua.MessageSecurityModeSign, cert)
if err != nil {
    return err
}
c, err := opcua.NewClient(endpoint,
    opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
    opcua.Certificate(cert),
    opcua.PrivateKey(key),
    opcua.TrustedCertificates(serverCert),
)
```

### Production (Full Security)

For production environments with encryption and authentication: the strongest
endpoint both sides have, a trust list with the revocation lists of its CAs, and a
user:

```go
endpoints, err := opcua.GetEndpoints(ctx, endpoint)
if err != nil {
    return err
}
ep, err := opcua.SelectEndpoint(endpoints, "", ua.MessageSecurityModeSignAndEncrypt, cert)
if err != nil {
    return err
}
c, err := opcua.NewClient(endpoint,
    opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeUserName),
    opcua.Certificate(cert),
    opcua.PrivateKey(key),
    opcua.TrustList(trustList), // *ua.TrustListDataType: certificates and CRLs
    opcua.AuthUsername("operator", password),
)
```

### Auto-Detection

Let the library choose the best security from available server endpoints:

```go
// Discover endpoints
endpoints, _ := opcua.GetEndpoints(ctx, "opc.tcp://server:4840")

// Select the most secure endpoint this client can use with its certificate.
// policy and mode may be "" and ua.MessageSecurityModeInvalid ("don't care").
ep, err := opcua.SelectEndpoint(endpoints, policy, mode, cert)

opts := []opcua.Option{
    opcua.SecurityFromEndpoint(ep, authType),
    opcua.Certificate(cert),
    opcua.PrivateKeySigner(key), // RSA, ECDSA, Ed25519 or Ed448
}
```

The endpoints of `GetEndpoints` come over a channel without security. The CreateSession response returns the server's endpoints again, over the secure channel, and Part 4 §5.7.2.2 (serverEndpoints) has the client verify that list with the list it got from discovery. The client makes two comparisons, and when either finds a difference it closes the session before ActivateSession and Connect fails with an error matching `ua.StatusBadSecurityChecksFailed`:

- **The selected endpoint.** CreateSession compares the endpoint given to `SecurityFromEndpoint` with the endpoints of the response: when no endpoint there has the same application URI, security policy, mode and level, transport profile and user token policies (the URL is not compared), the connection is refused. This comparison is skipped when other options changed the security policy or mode after `SecurityFromEndpoint`.
- **The list the endpoint was selected from.** The client compares that list with the endpoints of the response whenever it knows the list:
  - when it is given with `opcua.DiscoveredEndpoints(endpoints)`;
  - by default, when the endpoint given to `SecurityFromEndpoint` is one of the endpoints `opcua.GetEndpoints` or `Client.GetEndpoints` returned (the same pointer, as `SelectEndpoint` returns it, not a copy): the client then compares the whole answer it came in. `DiscoveredEndpoints` takes precedence over that answer.

Both applications also compare the ApplicationUri of the peer with its certificate there (Part 4 §5.7.2.1): the client closes the session of a server whose certificate is not for the ApplicationUri of its endpoint in the response, and the server refuses a `clientDescription` with an ApplicationUri that is not in the client certificate; both report `Bad_CertificateUriInvalid`. Nothing is compared with policy None and, by the client, with `InsecureSkipVerify`.

The client also compares the server certificate of the CreateSession response with the one it opened the SecureChannel with, issuers aside, on opc.tcp and opc.wss with a mode other than None ("For SecureChannels that use the ApplicationInstanceCertificate the Client shall verify that this Certificate is the same as the one it used to create the SecureChannel", Part 4 §5.7.2.2), also with `InsecureSkipVerify`. Another one closes the session; CreateSession and Connect return `Bad_SecurityChecksFailed`. On opc.https nothing is compared, neither with the TLS certificate nor with that of the endpoint (§6.1.8): the certificate is validated, and the ServerSignature proves its key.

The client compares only the endpoints of the transport profile of its channel ("A Client shall compare only the EndpointDescriptions that match the transportProfileUri of the current SecureChannel", Part 4 §5.7.2.2); an endpoint without a transport profile is UA TCP. So over opc.tcp a difference in the opc.wss or opc.https endpoints does not matter. The two lists of that transport differ when an endpoint of one has no endpoint in the other with

| Field | Compared |
|-------|----------|
| `SecurityPolicyUri`, `SecurityMode`, `SecurityLevel`, `TransportProfileUri` | always, as values |
| `UserIdentityTokens` | always, as a set of user token policies (PolicyId, TokenType, IssuedTokenType, IssuerEndpointUrl, SecurityPolicyUri); their order does not matter |
| `ApplicationUri` of `Server` | when both endpoints carry an `ApplicationDescription` |
| `ServerCertificate` | never: it is not one of the parameters the client verifies |
| `EndpointUrl` | never: the client may reach the server under another name than the one the server uses |

The order of the lists does not matter, nor does an endpoint that occurs more than once (for example under two URLs). So a list in another order is the same; a missing endpoint, an extra endpoint, or an endpoint with another security mode, policy or level is a difference. Part 4 §5.7.2.2 recommends that servers return only the application URI, endpoint URL, security mode and policy, user token policies, transport profile and security level in the CreateSession response, and "Only the recommended parameters shall be verified by the Client": until v1.56.0 the client also compared the certificates of the endpoints and the endpoints of all transports. The certificate of the channel is verified where the specification asks for it: when the SecureChannel is opened and, as above, in the CreateSession response.

The list applies to every CreateSession of the client, also those of a reconnect. When the client fetches the endpoints again after the server certificate changed (with `AutoReconnect`, see [Certificates of Open Connections](#certificates-of-open-connections)), it compares the following CreateSession with that new list. A server whose endpoints changed since the client discovered them is refused until the client is created again from a new `GetEndpoints`.

A go-opcua server answers `GetEndpoints` (Part 4 §5.5.4) and CreateSession (§5.7.2) with the same endpoints for the same URL: those whose URL is the one the client named, with the scheme and the host compared without regard to letter case, one trailing slash ignored and the path compared as it is, or all its endpoints when none has that URL. So a client that names the server with another letter case for the host, or with a trailing slash, gets the same list from both services, also from a server with opc.wss or opc.https endpoints next to opc.tcp.

`opcua.InsecureSkipDiscoveredEndpointsCheck()` turns the comparison of the list off, wherever the list comes from: the behaviour of v1.32.1 and earlier. Without it, the client cannot tell whether the `GetEndpoints` answer it selected from lists the endpoints the server offers, so use it only for a server whose two lists are known to differ. The comparison of the selected endpoint stays.

```go
endpoints, _ := opcua.GetEndpoints(ctx, "opc.tcp://server:4840")
ep, _ := opcua.SelectEndpoint(endpoints, "", ua.MessageSecurityModeInvalid, cert)

// ep came from GetEndpoints: the client compares endpoints with the
// CreateSession response. With a copy of ep, or endpoints from elsewhere,
// give the list explicitly:
opts := []opcua.Option{
    opcua.SecurityFromEndpoint(ep, authType),
    opcua.DiscoveredEndpoints(endpoints),
    opcua.Certificate(cert),
    opcua.PrivateKeySigner(key),
}
```

`opcua.SelectEndpoint` ranks by the server's `SecurityLevel` like `ua.SelectEndpoint`, but only among the endpoints the client can use: it leaves out policies this library does not implement and secured endpoints whose policy does not fit the key type of the certificate. That matters with servers that offer RSA and ECC endpoints, where the highest ranked endpoint is an ECC one that a client with an RSA certificate cannot open.

Where a server gives several usable endpoints the same `SecurityLevel` the ranking of this library decides (see [ECC Security Policies](#ecc-security-policies)). open62541 does that for all its ECC policies; a client with a P-256 certificate then gets `ECC_nistP256_ChaChaPoly`, one with an Ed25519 certificate `ECC_curve25519`, one with an Ed448 certificate `ECC_curve448`.

---

## Access Control (Server)

The server supports fine-grained authorization through the `AccessController` interface:

```go
type AccessController interface {
    CheckRead(ctx context.Context, session *server.Session, nodeID *ua.NodeID) ua.StatusCode
    CheckWrite(ctx context.Context, session *server.Session, nodeID *ua.NodeID) ua.StatusCode
    CheckBrowse(ctx context.Context, session *server.Session, nodeID *ua.NodeID) ua.StatusCode
    CheckCall(ctx context.Context, session *server.Session, methodID *ua.NodeID) ua.StatusCode
}
```

### Custom Access Controller

```go
type RoleBasedAC struct {
    server.DefaultAccessController // adds no checks to Read, Browse and Call
    adminNodes map[string]bool
}

func (ac *RoleBasedAC) CheckWrite(ctx context.Context, sess *server.Session, nodeID *ua.NodeID) ua.StatusCode {
    if !ac.adminNodes[nodeID.String()] {
        return ua.StatusOK
    }
    // Only sessions with the SecurityAdmin role write protected nodes.
    for _, role := range sess.Roles() {
        if role.Equal(ua.RoleSecurityAdmin.NodeID()) {
            return ua.StatusOK
        }
    }
    return ua.StatusBadUserAccessDenied
}

// Apply to server
s, err := server.New(
    server.WithAccessController(&RoleBasedAC{
        adminNodes: map[string]bool{"ns=1;i=1001": true},
    }),
    // ... other options
)
```

`server.Session` is the session of the request, nil without one: `ID()`, `Identity()` (the user identity token as the client sent it), `Roles()` (see [the roles of a session](#the-roles-of-a-session)) and `ClientCertificate()`. It does not expose the AuthenticationToken or the nonces.

The server checks an operation against the AccessRestrictions of the node (Part 3 §5.2.11), its RolePermissions (§5.2.9), the `AccessController`, the AccessLevel, WriteMask or Executable, and the Guards; all of them have to allow it. RolePermissions are those of the node or else the DefaultRolePermissions of its namespace (§4.9.3), and are enforced under every `AccessController`: "If this Attribute is available for a Node, then Client access to the Node shall be limited to the Permissions granted by this Attribute and any AccessLevels or AccessRestrictions that are set". A controller narrows the access; it never grants what the RolePermissions refuse. A node with neither is up to the controller. See [RolePermissions: what to configure](#rolepermissions-what-to-configure).

The `DefaultAccessController` adds no checks of its own. Override it to enforce your security model.

### Decision points of the application

The `AccessController` and its optional interfaces, the Guards, a `CallPrivilege`, the `PubSubAuthorizer`, the `PushAuthorizer`, the Authorizers of `RoleManagement`, `FileConfig`, `FileDirectoryConfig` and `TrustListConfig`, the `security.Authorizer` of a KeyService, and the `ControlAuthorizer` and `CMAuthorizer` of `uafx/fxserver` are decision points of the application. They narrow what the server allows; the server treats their answers alike:

- `ua.StatusOK` allows the operation and a Bad code refuses it with that code. Any other code, Good or Uncertain, refuses it with `Bad_UserAccessDenied`: the operation is not carried out, its result says so, and its audit event (AuditWriteUpdateEventType, AuditUpdateMethodEventType, ...) has Status false. A `security.Authorizer` refuses with `Bad_UserAccessDenied` when its error is a StatusCode without the Bad bit; a `CallPrivilege` answers true or false.
- What they get is theirs: `Session.Roles()` and `Session.Identity()` return copies, `MethodCallerFromContext` returns a copy of its own on each call, and each Authorizer is handed a copy of the `MethodCaller` (a KeyService Authorizer of the `security.Caller`). Changing it changes nothing that the server checks or records afterwards.
- A refusal of the application does not replace a code that the specification gives every user. The server checks, in this order: what the session may do by its own permissions (the diagnostics of other sessions, RolePermissions), as without an application; then what holds for everyone; then the decision points; then the Attributes of the user (UserAccessLevel, UserWriteMask, UserExecutable) where the service checks them. A RolePermission refusal keeps its place before the checks for everyone, so the result does not tell more about a node than without an application.

| Service | Checked before the decision points of the application |
|---|---|
| Read | the node exists (`Bad_NodeIdUnknown`, for a namespace of the server), its AccessRestrictions (`Bad_SecurityModeInsufficient`), the CurrentRead bit of AccessLevel of a Value (`Bad_NotReadable`) |
| Write | as Read, with the CurrentWrite bit of a Value, and the WriteMask of another Attribute (`Bad_NotWritable`; `Bad_AttributeIdInvalid` for an Attribute that does not exist) |
| HistoryRead, HistoryUpdate | the AccessRestrictions of the node, the HistoryRead or HistoryWrite bit of its AccessLevel (`Bad_NotReadable`, `Bad_NotWritable`); for events, the AccessRestrictions of the notifier |
| Call | the AccessRestrictions of the Object and the Method and the Executable Attribute (`Bad_NotExecutable`), then the Object (`Bad_NodeIdUnknown`) and a handler for the Method (`Bad_MethodInvalid`). A UserExecutable that refuses the session comes before the last two, as without an application |
| Browse, TranslateBrowsePathsToNodeIds | the node to browse, or the starting node, exists (`Bad_NodeIdUnknown`); AccessRestrictions with ApplyRestrictionsToBrowse (`Bad_SecurityModeInsufficient`) for every node, also those of BrowseNext and Query |
| AddNodes, AddReferences, DeleteNodes, DeleteReferences | the AccessRestrictions of the nodes the operation changes |
| CreateMonitoredItems, samples of data items | the AccessRestrictions of the node, the CurrentRead bit of AccessLevel of a Value (`Bad_NotReadable`, reported in the Publish response) |

A node of a namespace of the application, other than a `NodeNameSpace`, is not looked up before the decision points: the namespace tells whether it exists when the operation is carried out. Without a decision point of the application (the `DefaultAccessController` and no Guard) the checks are those of the service, in its own order, and cost nothing more.

A decision ends with the session or request it was asked for. When the session of the request was ended while the decision point was asked (CloseSession, or the server closed it, at its timeout or for a new session), an operation it allowed that has not started is `Bad_SessionClosed`; when the context of the request ended (`Close`, or the end of the context given to `Start`, which cancel the context of every request and so the `ctx` the decision point gets), it is `Bad_Shutdown`. This holds for each operation of Read, Write, HistoryRead, HistoryUpdate, Call, Browse, BrowseNext, TranslateBrowsePathsToNodeIds, the node management services and CreateMonitoredItems. What the request did before stays done: a Write of several nodes is not a transaction, and an operation that has begun is carried out. Sampling and event delivery are not requests: their checks have a context that is not cancelled, and use the rights the session and channel of the subscription have when they run.

A decision, of the server or of the application, is also bound to what it was made for: the user and the Roles of the session, the permissions, and each Node as it is when the decision is made. An operation that a change of them overtook is refused with `Bad_UserAccessDenied`, also with the `DefaultAccessController`; Browse, TranslateBrowsePathsToNodeIds and Call, before the Method is called, decide again instead. An operation whose node was deleted meanwhile, with no other node in its place, has the status the service has for a node that does not exist, the result of the operation once the node is deleted: a node removed by the application while it is used, such as an object of a PubSub component, is unknown, not denied. That is `Bad_NodeIdUnknown` for Read (since v1.57.2), and since v1.57.3 for Write, HistoryRead and HistoryUpdate, the samples of data MonitoredItems, Query values, BrowseNext, DeleteNodes, a deferred write of a `ValueWriter` and `Server.WriteValue`, `UpdateValue` and `ReadValue` (Part 4 §5.11.2.4, §5.11.4.4, §5.11.3.4, §5.11.5.4, §5.8.4.4); `Bad_ParentNodeIdInvalid` for the parent of AddNodes (§5.8.2.4); `Bad_SourceNodeIdInvalid` and `Bad_TargetNodeIdInvalid` for AddReferences and DeleteReferences (§5.8.3.4, §5.8.5.4). Browse, TranslateBrowsePathsToNodeIds, Call and event delivery decide again and see the node gone.

Each Attribute has a permission (Part 3 §8.55), which the server checks in Read, Write, Query and the monitored items:

| Attribute | Read | Write |
|---|---|---|
| Value | Read | Write |
| RolePermissions | ReadRolePermissions | WriteRolePermissions |
| Historizing | Browse | WriteHistorizing |
| others | Browse | WriteAttribute |

An own `AccessController` is asked `CheckRead` and `CheckWrite` for every Attribute, unless it implements `AttributeAccessController` (`CheckReadAttribute`, `CheckWriteAttribute`), which is asked for the Attributes other than the Value; it can delegate to `RBACAccessController.Attributes()`. A type that embeds an `RBACAccessController` is an own one; the embedded controller has to allow the Attribute as well, as `RBACAccessController.Attributes()` does.

A call needs the Call permission of the Object (or ObjectType) and of the Method (Part 3 §8.55), the AccessRestrictions of both and the Executable and UserExecutable of the Method. "Independent of the methodId parameter, the RolePermissions are always verified with the Method Node that is the target of a HasComponent from the Node defined by objectId" (Part 4 §5.12.2.2). `CheckCall` gets the Method only; an `AccessController` that implements `MethodAccessController` is asked `CheckCallMethod` with the Object as well, and both have to allow the call. A call is made with the Roles that the session has once it is allowed (`MethodCaller.Roles`): one whose Roles changed while the controller was asked is checked again, and is `Bad_UserAccessDenied` while they go on changing, and one of a session that was closed is `Bad_SessionClosed`. A change of the RoleSet is checked against the Roles that the session has by the configuration it changes.

The Browse permission is that "to see the references to and from the Node" (Part 3 §8.55): Browse, BrowseNext, TranslateBrowsePathsToNodeIds and Query neither return nor follow a Reference to a node that `CheckBrowse` denies, or whose AccessRestrictions with ApplyRestrictionsToBrowse (§8.56) the channel does not fulfil. `CheckBrowse` is called for each of these nodes. A path that leads through such a node is `Bad_NoMatch`; one that starts at it has the status of browsing it. The Changes of ModelChangeEvents and SemanticChangeEvents are those of the nodes that the session may browse, when the event occurs, when it is put into a Publish response and when Republish sends it again, and in a HistoryRead, which has none of nodes that are no longer in the address space; an event that has no others is not sent. This is a deliberate interpretation: no clause limits the Changes.

Data monitored items have the rights of the session and channel their subscription has at the time, not those it had when they were created (Part 4 §5.13.2.1, §5.7.3.1):

- An item that the user may not read (`Bad_UserAccessDenied`, `Bad_NotReadable`) is created all the same and reports that status; any other status is the result of CreateMonitoredItems (`Bad_NodeIdUnknown`, `Bad_SecurityModeInsufficient` of AccessRestrictions). Whether the Variable allows the deadband of such an item (`Bad_FilterNotAllowed`, `Bad_MonitoredItemFilterUnsupported`) is found when the user may read it and reported in the Publish response: the results of CreateMonitoredItems and ModifyMonitoredItems do not tell its DataType.
- `CheckRead`, the AccessRestrictions and the AccessLevel are checked before a value is sampled, again when it goes into a Publish response, and when a message is sent again (Republish, which answers `Bad_MessageNotAvailable` when the session may not read a value of the message). A value queued or sent under another user, role or channel is not delivered to one that may not read it. Events are checked the same way, see below.
- An ActivateSession of an active session (another user, other roles, another channel), TransferSubscriptions, a change of the managed RoleSet, `Server.SetNamespaceDefaults` and `Node.SetAttribute` of AccessLevel, UserAccessLevel, AccessRestrictions or RolePermissions re-evaluate the items: one that lost its rights reports the status once, one that got them starts to report values. A change that only an own `AccessController` knows of is reported with the next sample or Publish response of the item, or at once after `Server.ChangeNotification` for the node.
- `CheckRead` is therefore called often, concurrently and outside of requests: it has to return promptly, and must not wait for a lock held around a call of `ChangeNotification` or `SetAttribute`.

Event monitored items deliver the events that the session may receive:

- "A Client only receives an Event if this bit is set on the Node identified by the EventTypeId field and on the Node identified by the SourceNode field" (Part 3 §8.55, ReceiveEvents): the server checks both for every event. A node without RolePermissions, also by the defaults of its namespace, grants it, as does a SourceNode that is null or not in the address space. An `AccessController` of your own withholds more with `EventSourceAccessController` (`CheckReceiveEventsFrom`), or of the audit events with `EventAccessController`.
- The AccessRestrictions of the EventType and of the SourceNode, their own or the DefaultAccessRestrictions of their namespaces, apply to the events as those of the EventNotifier do, under every `AccessController`: an event is for the Sessions whose channel fulfils all three, when it occurs, when it is put into a Publish response, when Republish sends that again and in a HistoryRead. A null SourceNode, or one that is not in the address space, restricts nothing. This is a deliberate interpretation of Part 3 §8.55 and §8.56 with Part 2 §3.1.1: ReceiveEvents is a permission of the nodes that the EventType and SourceNode fields identify, the restrictions of a node apply to all its permissions but Browse, and "Operations can only be performed on a Node if the Client has the necessary Permissions and has satisfied all of the AccessRestrictions".
- An audit event is one that the server reports as such or whose EventType is the AuditEventType or a subtype, also of another namespace. An `EventAccessController` is asked for each. A type without RolePermissions of its own also needs those of the nearest supertype that has some: "the ability to subscribe for Audit Events is restricted to appropriate users and/or applications" (Part 2 §4.14.1).
- The OldValue, NewValue, OldValues and NewValues of an AuditWriteUpdateEventType or AuditHistoryUpdateEventType, or a subtype, are `Bad_UserAccessDenied` for a session whose user may not read the Attribute of the SourceNode that was written (Read of the Value, with its UserAccessLevel, ReadRolePermissions of the RolePermissions, Browse of the others) or its history (ReadHistory), by the RolePermissions and the `AccessController`: "the Server shall set the event field to Bad_UserAccessDenied if the value is not accessible to the user associated with the Session" (Part 4 §7.22.3). A whereClause sees null. It is checked when the event occurs, when it is put into a Publish response, when Republish sends that again and in a HistoryRead, which also hides the values of an event whose history has no SourceNode; an audit event keeps its EventType, SourceNode and AttributeId when a HistoryUpdate replaces it. The event itself, with its SourceNode, AttributeId, user and status, is for those who may receive it. What the AccessLevel lets nobody read is not hidden. The values of a SourceNode that the address space does not hold, deleted since the event or never there, are hidden from every session: its rights cannot be checked. A node of a namespace that holds no Nodes, as a `MapNamespace`, is decided by the `AccessController` as a Read of it is. PublishedEvents of PubSub have no session, see [pubsub.md](pubsub.md); audit events that the application reports elsewhere, such as in a log, have the values.
- The AccessRestrictions of the notifier (§8.56) hold for its event items: CreateMonitoredItems answers `Bad_SecurityModeInsufficient`, and a notifier that gets them later delivers nothing over a channel that does not fulfil them.
- Both are checked when the event occurs, when it goes into a Publish response, and when a message is sent again (Republish).

The history of a node needs its own permissions (Part 3 §8.55), which the server checks; an `AccessController` with `HistoryAccessController` is asked for them too:

| Operation | Permission |
|---|---|
| HistoryRead of values and events | ReadHistory |
| HistoryUpdate: Insert | InsertHistory |
| HistoryUpdate: Replace | ModifyHistory |
| HistoryUpdate: Update | InsertHistory and ModifyHistory |
| HistoryUpdate: deletes | DeleteHistory |

Any other controller is asked `CheckRead` for a HistoryRead and `CheckWrite` for a HistoryUpdate; one that embeds an `RBACAccessController` also needs what `RBACAccessController.History()` says. The events of a HistoryRead are those that the session may receive live: ReceiveEvents on their EventType and SourceNode, or what the `EventSourceAccessController` says.

UserAccessLevel, UserWriteMask and UserExecutable are read with what the session may do (Part 3 §5.6.2, §5.2.8, §5.7), in Read, monitored items and Query: what the node stores for every user, without the bits whose permission the RolePermissions do not give the session. The `RBACAccessController` and an `AccessController` that implements `AttributeAccessController` or `HistoryAccessController` are asked for each of them as well; any other controller is not. A `CallPrivilege` does not show in UserExecutable.

Reading the UserRolePermissions Attribute of a node (with Read, a monitored item or Query) returns the entries of its RolePermissions for the roles of the session only (Part 3 §5.2.10); a request without a session has the Anonymous role. RolePermissions lists every role.

### The roles of a session

The server assigns three roles itself (Part 3 §4.9.1, OPC 10000-18 §4.3), whatever grants the others:

| Role | Sessions |
|---|---|
| Anonymous | every activated session, also one with a user |
| AuthenticatedUser | a session whose UserNameIdentityToken, X509IdentityToken or IssuedIdentityToken the server accepted |
| TrustedApplication | a session whose application certificate the server validated successfully, on a channel with mode Sign or SignAndEncrypt |

The `RoleMapper` (`WithRoleMapper`) and the managed RoleSet (`WithRoleManagement`) add roles. They cannot take one of the three away, and AuthenticatedUser or TrustedApplication that a `RoleMapper` returns for a session that does not meet the condition is ignored. Each role is listed once. The roles are assigned at each ActivateSession, when the user identity of a session expires, and when a role of the RoleSet changes.

- Permissions add up: "the Server goes through the list of Roles granted to the Session and logically ORs the Permissions" (Part 3 §4.9.3). What RolePermissions, or the DefaultRolePermissions of a namespace, grant to Anonymous they grant to everybody. RolePermissions cannot give the Anonymous role what authenticated sessions do not get.
- Anonymous is a baseline role, not proof that a session has no user. Code that has to know looks at `Session.Identity()` (`MethodCaller.Identity`).
- TrustedApplication follows from the validation of the certificate (`WithClientTrustList`, `WithClientCertificateTrustList`, `WithClientCertificateValidator` or push management), not from the configuration of a validator: the certificate of the session was accepted, is that of the SecureChannel, which is validated when the channel is opened and its token renewed (Part 4 §6.1.7), and the client proved the possession of its key. With `WithInsecureAcceptUntrustedClientCertificates` the server accepts every certificate without a validation, so no session has the role. A validator of the application that returns nil has decided that it trusts the client. Errors suppressed with `WithTrustListValidation` do not take the trust away: the trust list check itself cannot be suppressed (Part 4 §6.1.3 Table 100). A session of opc.https with a SecurityPolicy other than None can have the role: its certificate is checked in the CreateSession / ActivateSession handshake (Part 6 §7.4.1) and at the rate of channel renewals (Part 4 §6.1.7). A TLS client certificate, validated by the listener or not, has no part in it. The certificate of an X.509 user is not that of the application.

### Managed roles (OPC 10000-18)

`server.WithRoleManagement` lets a security administrator configure the
roles at run time with the RoleSet and Role Methods of OPC 10000-18
(AddRole, RemoveRole, AddIdentity, RemoveIdentity, AddApplication,
RemoveApplication, AddEndpoint, RemoveEndpoint) and the Writes of
ApplicationsExclude and EndpointsExclude. What it means for security:

- Every change needs an [encrypted channel](#opchttps-and-the-security-mode)
  and the SecurityAdmin role,
  or what `RoleManagement.Authorizer` allows; seed the first administrator
  with `Server.RoleSet().AddIdentity` (or the `RoleMapper`), as the
  RoleSet starts without one.
- A session gets the roles of the `RoleMapper` plus the roles whose rules
  it complies with (§4.4.1) plus those of
  [its authentication](#the-roles-of-a-session); a change applies to the
  active sessions at once.
- An Anonymous rule cannot be given to SecurityAdmin, ConfigureAdmin or
  SecurityKeyServerAdmin (`Bad_RequestNotAllowed`, §4.4.1).
- "The Properties and Methods of the RoleType ... shall only be
  browseable, readable, writeable and callable by authorized
  administrators through an encrypted channel" (§4.4.1). The Methods and
  the Writes check it themselves. Browse and Read of the Properties follow
  the RolePermissions (SecurityAdmin) and AccessRestrictions (signed and
  encrypted) of the NodeSet.
- An EndpointsExclude entry with SignAndEncrypt also excludes the opc.https
  endpoint of its policy, whose mode is Sign (Part 6 §7.4.1) and was
  SignAndEncrypt before v1.43.0.
- Application rules and Applications use the ApplicationUri of the Client
  Certificate, and only of one the server validated
  (`WithClientTrustList`, `WithClientCertificateTrustList`,
  `WithClientCertificateValidator` or
  push management) on a signed channel: a certificate accepted only through
  `WithInsecureAcceptUntrustedClientCertificates` does not count as trusted.
  `Session.ClientTrusted` and `MethodCaller.ClientTrusted` report such a
  session; the owners of UAFX ControlGroup Locks follow the same rule
  ([UAFX guide](uafx.md#controlgroups)).
- Role and GroupId rules read the `roles` and `groups` claims of a JWT
  (Part 6 §6.5.2.3) the `IssuedTokenValidator` accepted; they are refused
  unless the server's issued token policy is `IssuedTokenTypeJWT`.
- RemoveRole deletes the role's RolePermissions everywhere (§4.2.3).
- The configuration is kept in memory only, unless `WithRoleSetStore`
  persists it. `rolestore.OpenDir` writes the rules that grant every role,
  SecurityAdmin included, to its directory: whoever can write that
  directory can grant themselves any role on the next start. The directory
  is created 0700 and its files 0600 (`fxstore.FileStore`), a directory the
  group or others may write is refused, and the directory is locked
  exclusively. For integrity or encryption at rest, pass `rolestore.Open`
  an `fxstore.Store` that provides it. A store that does not decode, of
  another `Owner`, or with a role the server would refuse fails `Start`:
  the server does not start with a RoleSet it cannot restore completely. A
  change whose write fails is not made.

### Writable Attributes

The `AccessController` decides who may write a node; the node decides which of its attributes can be written at all:

- **Value:** governed by AccessLevel and UserAccessLevel (Part 3 §5.6.2). NodeSet2 imports apply the schema default `CurrentRead` when a variable has no AccessLevel ([below](#access-of-imported-nodes)), and the namespace-0 Server variables the server builds itself (ServerStatus and its children, CurrentTime, NamespaceArray, OperationLimits) are `CurrentRead`: clients cannot write them under any AccessController.
- **Every other attribute:** writable through the Write service only where the node's WriteMask has its bit (Part 3 §5.2.7, §8.60), else `Bad_NotWritable`. A UserWriteMask on the node narrows that per user (§5.2.8, `Bad_UserAccessDenied`), and a value of the wrong DataType is `Bad_TypeMismatch`.
- **Defaults:** nodes built with the Go API have no WriteMask, so clients can write only their Value, as in UA-.NETStandard and open62541. Set `ua.AttributeIDWriteMask` (UInt32) on a node to open DisplayName, Description and the others. NodeSet2 imports keep their WriteMask ([below](#access-of-imported-nodes)), and AddNodes keeps the WriteMask the client sends.
- **Never writable:** NodeId and NodeClass, whatever the WriteMask says, because the address space is keyed by them.

Code in the server that calls `Node.SetAttribute` directly is not subject to the WriteMask or the AccessLevel.

### Access of imported nodes

`UserAccessLevel`, `UserWriteMask` and `UserExecutable` of a NodeSet are "Not used. Kept in schema for backward compatibility" (OPC 10000-6 Annex F, Tables F.2, F.8 and F.9). go-opcua deviates from it on purpose, in the restrictive direction only:

| In the NodeSet | What clients may do at most |
|---|---|
| `UserAccessLevel`, `UserWriteMask` or `UserExecutable` is present | the bits it has in common with `AccessLevel`, `WriteMask` or `Executable`. It restricts and never grants; an explicit 0 closes the node |
| `UserAccessLevel` above 255 | `CurrentRead` of the `AccessLevel`, with a warning in the log. A value that is no number fails the import |
| absent, a node of the application | `AccessLevel`, `WriteMask` without the bits of the attributes that decide about the access (WriteMask, UserWriteMask, AccessLevel, UserAccessLevel, AccessLevelEx, Executable, UserExecutable, RolePermissions, AccessRestrictions), `Executable` |
| absent, a protected node | `CurrentRead` of the `AccessLevel`, no WriteMask |

Protected are the nodes for which the document does not tell who may write them, or whose writes have constraints that only their runtime knows:

- the nodes of namespace 0, and nodes with a BrowseName of namespace 0 or of another model of the OPC Foundation (a namespace below `http://opcfoundation.org/UA/`): the declarations, status, capabilities and configuration of DI, UAFX and the others, and the Properties of Roles;
- types and the nodes of type definitions. A Mandatory child that AddNodes makes of an InstanceDeclaration begins with its attributes and is closed too. So is a node with a parent that the server does not have, as that may be a type;
- variables of SelectionListType, whose RestrictToList (OPC 10000-5 §7.18) the application enforces;
- nodes with RolePermissions, of their own or the default ones of their Model, when the server has the `DefaultAccessController`, or a type that embeds it: the application opens them.

To open a protected node, set the attribute in the NodeSet (`UserAccessLevel="3"`) or with `Node.SetAttribute`, or take the writes with `Node.SetValueWriter`. The AccessController, AccessRestrictions and OperationGuards, such as the Locks of a ControlGroup, apply to every node.

The `DefaultAccessController` and the `RBACAccessController` let every session write what a node allows that has no RolePermissions, in a namespace without default ones. A server whose NodeSet has writable variables of the application needs an AccessController that restricts them, or `UserAccessLevel="1"`.

### RolePermissions: what to configure

From v1.43.0 the RolePermissions and DefaultRolePermissions limit every session, also under the `DefaultAccessController` and an `AccessController` of your own; there is no option to turn that off. Nodes of the application that have no RolePermissions, in a namespace without default ones, behave as before.

Where they come from: the NodeSet of namespace 0 and the NodeSets of the OPC Foundation, NodeSets the application imports (and the default ones of their `Model`), `Node.SetAttribute(ua.AttributeIDRolePermissions, …)`, `Server.SetNamespaceDefaults`, and Writes of administrators.

What needs a Role, with the NodeSets that the library ships:

| Function | Role |
|---|---|
| PubSub configuration Methods and changes through the PubSubConfiguration file, and the UAFX connections that configure PubSub for the client | ConfigureAdmin |
| UAFX EstablishConnections and CloseConnections, from v1.50.0 and unless the NodeSet, the application or the DefaultRolePermissions of their namespace give them RolePermissions ([UAFX guide](uafx.md#who-may-call-them)) | ConnectionAdmin (of the UAFX Data namespace) |
| UAFX control of a ControlGroup, InitLock of a Lock of a ControlGroup that is not controlled (from v1.54.0) and BreakLock, unless a `ControlAuthorizer` decides | ConnectionAdmin |
| UAFX ConnectionManager: Edit, Process, the writes of a set, the configuration file, BreakLock, unless a `CMAuthorizer` decides | ConfigureAdmin |
| SKS: the Methods of SecurityGroups, PubSubKeyPushTargets and their folders | SecurityKeyServerAdmin |
| SKS: SetSecurityKeys | SecurityKeyServerPush or SecurityKeyServerAdmin |
| Push certificate management (ServerConfiguration, CertificateGroups, TrustLists), with GetCertificates, CreateSelfSignedCertificate and DeleteCertificate from v1.50.0 | SecurityAdmin |
| RoleSet: the Roles, their Properties and Methods | SecurityAdmin |
| KeyCredentials (`WithKeyCredentials`, `WithManagedKeyCredentials`): the nodes | SecurityAdmin, ConfigureAdmin |
| KeyCredentials: the Methods | SecurityAdmin |
| Receiving audit events | SecurityAdmin |
| GetRecords of the UAFX logs (`fxserver.LogOptions`), from v1.45.0 and unless the application gives the Method RolePermissions | SecurityAdmin, ConfigureAdmin, ConnectionAdmin |
| Reading the RolePermissions of a node, where it says who may; DefaultRolePermissions | SecurityAdmin, ConfigureAdmin |
| GDS: certificate requests, revocation | CertificateAuthorityAdmin, or the application itself |
| Node management on nodes with RolePermissions or in a namespace with default ones | a Role with AddNode, DeleteNode, AddReference, RemoveReference |

An Authorizer (`PushManagement.Authorizer`, `RoleManagement.Authorizer`, `WithPubSubAuthorizer`, that of the KeyService, and of UAFX `ControlAuthorizer` and `CMAuthorizer`) decides about the calls that the RolePermissions allow: it no longer suffices alone. Nor do the RolePermissions: a call that the Authorizer refuses is refused whatever Role the session has.

`PushManagement.Authorizer`, `RoleManagement.Authorizer`, `ControlAuthorizer` and `CMAuthorizer` are delegated decisions: each replaces the Role the library asks for by default (SecurityAdmin; ConnectionAdmin for UAFX control, ConfigureAdmin for the ConnectionManager, the Roles Part 81 recommends) and nothing else. The native checks of the Call service (RolePermissions of the Object and the Method, AccessRestrictions, the `AccessController` and the Guards) come first and apply whatever the Authorizer answers. Where a Method has no RolePermissions, as the UAFX ControlGroup and ConnectionManager Methods of the NodeSets, the Authorizer is the only check of the Role; give the Methods RolePermissions to have both.

To keep an intended access:

1. Give the users the Role: `WithRoleMapper`, or `WithRoleManagement` and `Server.RoleSet().AddIdentity`. A `RoleMapper` adds to what it returned before:

   ```go
   server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
       roles := server.DefaultRoleMapper(tok)
       if u, ok := tok.(*ua.UserNameIdentityToken); ok && isAdmin(u.UserName) {
           roles = append(roles, ua.RoleConfigureAdmin.NodeID(), ua.RoleSecurityAdmin.NodeID())
       }
       return roles
   })
   ```

2. Or let a node grant more: `Node.SetAttribute` of RolePermissions, for one node, or `Server.SetNamespaceDefaults` for the nodes of a namespace of the application, or of an imported NodeSet, that have none of their own: it takes the place of the defaults of the `Model`, which always apply otherwise. The RolePermissions of a node replace the default ones. Keep the entries of administrators:

   ```go
   n := srv.Node(method)
   av, err := n.Attribute(ua.AttributeIDRolePermissions)
   if err != nil {
       return err // the node has none, and needs none
   }
   perms := append([]*ua.ExtensionObject(nil), av.Value.Value.Value().([]*ua.ExtensionObject)...)
   perms = append(perms, ua.NewExtensionObject(&ua.RolePermissionType{
       RoleID:      commissioner, // a Role of the application, see AddRole, or of the RoleMapper
       Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeCall,
   }))
   return n.SetAttribute(ua.AttributeIDRolePermissions, server.DataValueFromValue(perms))
   ```

   Call needs the permission on the Object of the Method as well, when that has RolePermissions.
3. For a privilege that is no Role, such as the ApplicationSelfAdmin of Part 12 §7.2, `Server.SetCallPrivilege` names a function that decides about the calls of one Method that its RolePermissions refuse. The GDS uses it.

An application with an Authorizer of its own does both: the RoleMapper gives its users the Role, or the RolePermissions name the Role of the application, and the Authorizer goes on deciding. `ExampleWithRoleMapper`, `ExampleNode_SetAttribute_rolePermissions` and `ExampleServer_SetNamespaceDefaults` (`server/example_access_test.go`) are the code.

**Roles of the application.** "Implementors can add additional Roles that have privileges equivalent to the Roles specified" (OPC 10000-6 §F.3); OPC 10000-14 §8.8 expects "different custom Roles ... for different SecurityGroups". Where the server itself asks for a well-known Role, this is how another one takes its place:

| Function | The other Role |
|---|---|
| PubSub configuration, SKS administration, SetSecurityKeys | Call in the RolePermissions of the Methods; the Authorizer has to allow the caller |
| GetSecurityKeys | Call in the RolePermissions of the SecurityGroup (`SecurityGroupConfig.RolePermissions`), and of its Object if that has any: access to the SKS gives the keys of no such group. The decision is about the SecurityGroup whose keys are handed out: one that is removed, replaced or modified while the Authorizer decides gives none (`KeyService.AuthorizedSecurityKeys`) |
| Push management, role management | Call in the RolePermissions of the Methods, and `PushManagement.Authorizer`, `RoleManagement.Authorizer`; without an Authorizer it is SecurityAdmin alone |
| UAFX EstablishConnections and CloseConnections | Call in the RolePermissions of the Methods, set before `fxserver.EnableConnections` |
| UAFX control and the Locks of ControlGroups, ConnectionManager | `ControlAuthorizer` (`ControlInitLock` for InitLock), `CMAuthorizer` |
| RequestServerStateChange, the KeyCredential Methods | Call in the RolePermissions of the Method, beyond those of the NodeSet |
| SessionSecurityDiagnosticsArray and the security diagnostics of other sessions; TransactionDiagnostics | Read in the RolePermissions of the Variable |
| EnabledFlag of the diagnostics | Write in its RolePermissions |
| GDS administration | none: map the users to DiscoveryAdmin or CertificateAuthorityAdmin, as Call on a Method of the Directory is also what an application needs that manages itself |

Anonymous, AuthenticatedUser and TrustedApplication never take the place of an administrator where the server itself asks for the Role, from RequestServerStateChange to EnabledFlag (§F.3: they "shall not be granted more access").

**Removing RolePermissions.** An empty array removes those of a node (OPC 10000-3 §5.2.9) and the defaults of its namespace apply. What the NodeSet of the node requires stays: "the RolePermissions are the minimum requirements" (§F.3). Such a node needs both, and its AccessRestrictions stay whatever is written ("shall not have that restriction removed"). A node without RolePermissions in its NodeSet, in a namespace without defaults, is unconfigured again. After `RemoveRole`, a node that only the removed Role had RolePermissions for grants nobody anything, until new ones are written.

**RolePermissions wider than the NodeSet.** RolePermissions that are written to a node, and are not empty, decide alone, also when they grant more than the NodeSet: §F.3 says what *implementors* may not do ("Implementors can add additional Roles ..., however, they may not make the Node more accessible"), and the RolePermissions of go-opcua are those of the NodeSets. Permissions are the administrator's to change ("Servers may allow administrators to write to the RolePermissions Attribute", §5.2.9), and the server "shall preserve all bits written by the Client". Whether Roles of the application are "equivalent" only the operator knows. A Client needs both WriteRolePermissions and the RolePermissions bit of the WriteMask (§8.55), which no node of namespace 0 has; `Node.SetAttribute` is the program's. Do not grant Anonymous or AuthenticatedUser more than the NodeSet of a specification does ("shall not be granted more access to the Node than is specified", §F.3): the server does not check it.

To narrow the access, set RolePermissions or an `AccessController`. `NewRBACAccessController` is still the one for node management that needs explicit permissions.

Before upgrading, look for what the sessions of the deployment do in the table above, and for NodeSets with `RolePermissions`: a Client without the Role gets `Bad_UserAccessDenied`, does not see the References to nodes it may not browse, and does not receive the events.

### Node Management

AddNodes, AddReferences, DeleteNodes and DeleteReferences are off unless the server is created with `server.EnableNodeManagement()` (`Bad_ServiceUnsupported` otherwise). When enabled, the RolePermissions decide under every AccessController: AddReference of the parent and AddNode in the DefaultRolePermissions of the namespace of the new node for AddNodes, DeleteNode, AddReference and RemoveReference for the others (Part 3 §8.55). Then an AccessController that implements `NodeManagementAccessController` decides each operation (`RBACAccessController`: the DeleteNode, AddReference and RemoveReference permissions, granted explicitly; AddNodes needs AddNode in the DefaultRolePermissions of the namespace of the new node, and AddReference of the parent); any other controller is asked `CheckWrite` for the changed node, and namespace 0 cannot be changed. Namespace 0 needs these permissions under every `NodeManagementAccessController`. See the [server guide](server-guide.md#dynamic-node-management).

The node at the other end of a Reference is authorized as well where that end changes: AddReferences, DeleteReferences with deleteBidirectional and DeleteNodes with deleteTargetReferences need AddReference or RemoveReference of it, if it has RolePermissions (Part 3 §8.55), and CheckWrite of it under an `AccessController` that is no `NodeManagementAccessController`, outside of namespace 0. DeleteNodes leaves a Reference that the user may not remove, and answers `Uncertain_ReferenceNotDeleted` (Part 4 §5.8.4). The AccessRestrictions of these nodes apply (Part 3 §8.56), and the Guards are asked CheckWrite for each, so that a locked element is not changed by other clients. Variables that AddNodes adds begin with the Values of their VariableType and InstanceDeclarations that the user may read, with null otherwise. The NodeVersion Property that DeleteNodes deletes with its node is authorized as the node is; neither is deleted if one of them is refused.

The TypeDefinition of a node that AddNodes adds needs no AddReference: HasTypeDefinition is a Reference of the new node, and "the Node to which the Reference is to be added" has to grant it (Part 4 §5.8.3.2; §8.55); the same holds for the Methods that an instance shares with its type. But the type has to be one that the user may browse (Browse permission, `CheckBrowse`, AccessRestrictions with ApplyRestrictionsToBrowse), `Bad_TypeDefinitionInvalid` otherwise: the node gets the Attributes and the hierarchy of the type (Part 3 §6.4.2), which that permission is about (§8.55). The library requires this; no clause does so explicitly.

---

## Server Certificate Validation

When connecting with `Sign` or `SignAndEncrypt` security mode, the client
validates the server's X.509 certificate by default.

### Trusting Server Certificates

A server certificate must chain to a certificate you trust: add the CA that
signed it, or the self-signed certificate itself, to the trust list. Without
one, every server certificate is rejected.

```go
// Load the CA certificate that signed the server's certificate
caCert, _ := loadX509Cert("server-ca.pem")

c, err := opcua.NewClient(endpoint,
    opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous), // from SelectEndpoint
    opcua.Certificate(clientCert),
    opcua.PrivateKey(clientKey),
    opcua.TrustedCertificates(caCert),
)
```

`TrustedCertificates` accepts one or more `*x509.Certificate` values. They are the only roots: the system CA pool is not used. The client then validates:

| Check | Description |
|-------|-------------|
| **Trust chain** | Certificate must chain to a trusted root (the certificates given to `TrustedCertificates`); no revocation list is checked, see below |
| **Expiration** | Rejects expired or not-yet-valid certificates |
| **Certificate usage** | The keyUsage, extendedKeyUsage and cA flag of OPC 10000-6 §6.2.2 Table 50, see [Certificate Usage](#certificate-usage) |
| **ApplicationURI SAN** | When using `SecurityFromEndpoint`, URI SANs must match the endpoint `ApplicationDescription` |
| **Host name** | With `VerifyServerHostName`, a DNS name or IP address of the certificate must be the host of the endpoint URL (OPC 10000-4 §6.1.3 Table 100, `Bad_CertificateHostNameInvalid`) |

The `ApplicationDescription` of an endpoint comes from GetEndpoints, which is not secured. Where the application knows the ApplicationUri of the server, it compares it with that of the endpoint; where it knows the address alone, `VerifyServerHostName` binds the certificate to the host. A UAFX `fxcm.ClientDialer` does one or the other ([UAFX](uafx.md#running-a-connectionmanager)).

### Sending issuer certificates

A peer validates a certificate back to a root CA (OPC 10000-4 §6.1.3). "These
Certificates may be stored locally or they may be provided with the
application Certificate". By default the client and the server send their
application instance certificate alone. `opcua.IssuerCertificates` and
`server.IssuerCertificates` send its issuers after it (OPC 10000-6 §6.2.6), in
GetEndpoints, OpenSecureChannel and CreateSession:

```go
s, _ := server.New(
    server.ApplicationIdentity(cert, key),
    server.IssuerCertificates(intermediateCA), // and the root, if it is to be sent
)
c, _ := opcua.NewClient(url,
    opcua.Certificate(clientCert), opcua.PrivateKey(clientKey),
    opcua.IssuerCertificates(intermediateCA),
)
```

- The certificates may be given in any order; those of the chain that starts at
  the certificate are sent. A server with several certificates sends each with
  its own issuers. `NewClient` fails when none of them issued its certificate.
- Revocation lists are not sent: the peer needs a current one for every CA of
  the chain.
- An OpenSecureChannel message carries as many issuers as fit its chunk (OPC
  10000-6 §6.7.2.3), GetEndpoints and CreateSession all of them.
- Thumbprints are those of the certificate, and the session signatures are made
  over it (OPC 10000-4 §6.1.8). A peer's signature over the chain as it was sent
  is accepted for the policies without SecureChannelEnhancements, as the clause
  has it.
- With `WithPushManagement` the CA certificates of the trust list of the
  DefaultApplicationGroup are used too, so a certificate of UpdateCertificate is
  sent with its issuers, which "are already required to be in the associated
  TrustList" (OPC 10000-12 §7.10.5). `server.IssuerCertificates()` without
  arguments uses these alone. A change of the trust list changes what is sent on
  new channels.
- The TLS certificate of opc.https and opc.wss is another matter: its chain is
  that of the `tls.Config`, or of UpdateCertificate for the DefaultHttpsGroup.

Chains of peers are accepted without any option. "All OPC UA applications shall
accept partial or complete chains" (OPC 10000-6 §6.2.6), but the clients of
open62541 1.5.11 and of async-opcua up to 0.19.0 do not connect to a server that sends them
([interop-gaps.md](interop-gaps.md)).

### Which certificates issue certificates

A trust list holds application instance certificates, trusted for themselves
(OPC 10000-6 §6.2.2 Table 50), and CA certificates, trusted for the
certificates they issue (§6.2.4 Table 52). Both may have the cA flag TRUE:
Table 50 accepts it in an application instance certificate "to ensure backward
interoperability". The client and the server tell them apart by the uses of
the certificate (OPC 10000-4 §6.1.3 Table 100: the uses "shall match use
requested for the Certificate (i.e. Application, Software or CA)"). A
certificate that issued another one of a chain is an issuer only when it has
the cA flag TRUE and

- keyCertSign in its keyUsage, if it has one (RFC 5280 §6.1.4 (n));
- cRLSign as well, if its keyUsage has keyEncipherment, dataEncipherment or
  keyAgreement, uses of the key of an application (Table 50);
- a keyUsage with keyCertSign and cRLSign, if it has a URI in its
  subjectAltName, as the ApplicationUri of an application instance
  certificate is.

Table 50 never asks cRLSign of an application instance certificate. A
certificate with the profile of an application without it is not an issuer:
a chain through it is refused with `Bad_CertificateIssuerUseNotAllowed`,
which no option suppresses, also when the certificate is trusted, accepted by
an `UntrustedCertificateHandler` or comes from IssuerCertificates. Such a
certificate is still accepted as the certificate of its own application, with
the checks of the other steps. A CA certificate with a URI in its
subjectAltName keeps its authority with the keyUsage of a CA, and so does one
without a URI and without a keyUsage, as older tools made them. The
extendedKeyUsage plays no part. This holds for every validation against
trusted certificates: `TrustedCertificates`, `TrustList`,
`WithClientCertificateTrustList`, `WithClientTrustList`, push management and
its groups, and `uapolicy.VerifyCertificate`.

IssuerCertificates are no trust anchors: a chain is trusted only through a
certificate of TrustedCertificates (or the certificate itself).

### Trust List with Revocation (client)

`opcua.TrustList` takes a whole `ua.TrustListDataType` (OPC 10000-12
§7.8.2.8): TrustedCertificates, TrustedCrls, IssuerCertificates and
IssuerCrls, for example one pulled from a GDS. `gds.Enrollment.ClientOptions`
uses it. Certificates of `TrustedCertificates` are trusted as well. The
client then validates the chain with the steps of OPC 10000-4 §6.1.3,
Table 100, and the error wraps their StatusCode:

| Check | StatusCode |
|-------|------------|
| The chain is complete, up to a self-signed certificate the server presents or a list holds, and its signatures are valid | `Bad_CertificateChainIncomplete`, `Bad_CertificateInvalid` |
| A certificate of the chain is trusted | `Bad_CertificateUntrusted` |
| Validity period | `Bad_CertificateTimeInvalid`, `Bad_CertificateIssuerTimeInvalid` |
| Every CA of the chain has a current revocation list, unless suppressed | `Bad_CertificateRevocationUnknown`, `Bad_CertificateIssuerRevocationUnknown` |
| Nothing in the chain is revoked; never suppressed | `Bad_CertificateRevoked`, `Bad_CertificateIssuerRevoked` |

Certificate usage and the ApplicationUri are checked as above. A revocation list is
current from its thisUpdate until its nextUpdate, and when it has no critical extension (a delta,
partial or indirect list); a certificate on an outdated list stays revoked.
The host name is not checked for a trusted certificate, and nothing is looked
up online (OCSP).

`opcua.TrustListValidation` suppresses a missing revocation list with the
bits of OPC 10000-12 §7.8.2.10: SuppressRevocationStatusUnknown for that of
the certificate's issuer, SuppressIssuerRevocationStatusUnknown for those
above. The other bits are refused.

`Client.SetTrustList` replaces the list of a running client. If it no longer
accepts the certificate of the current connection, the client closes the
connection, and with AutoReconnect connects again once the certificate passes
([Certificates of open connections](#certificates-of-open-connections)).

### Unknown Server Certificates

A server certificate that is not trusted is refused. An administrator can
decide otherwise (ConformanceUnit Security Administration) in two ways:

- `opcua.OnUntrustedCertificate(h)` asks `h`, which can ask the user or
  compare with a pinned certificate. An error refuses the certificate. The
  client waits for the decision at most `UntrustedCertificateWait` (default
  30 s), then refuses the certificate with `Bad_Timeout`; a handler that asks
  a person sets a longer wait.
- `opcua.InsecureAcceptAnyValidCertificate()` accepts it. **This does not
  authenticate the server**: anyone can make a valid certificate.

Either way the certificate must pass every other check: its chain is complete
with valid signatures up to a self-signed certificate (a self-signed
certificate is its own), nothing in it has expired or, with `TrustList`, is
revoked or has an unknown revocation status, its uses fit ([Certificate Usage](#certificate-usage)), a DNS name
or IP address of it is the host of the endpoint URL
(`Bad_CertificateHostNameInvalid`), and its URI is the ApplicationUri of the
server, which must be known from `SecurityFromEndpoint`
(`Bad_CertificateUriInvalid`). The client logs what it accepts at Warn, and
`PeerCertificate.Verified` is false. Unlike `InsecureSkipVerify`, which skips
every check, this still refuses an expired certificate or one for another
host or application.

### Validating Client Certificates (server)

`server.WithClientTrustList` is the server's `opcua.TrustList`, with the same
validation: the table [above](#trust-list-with-revocation-client) applies,
`Server.SetClientTrustList` replaces the list and `WithTrustListValidation`
suppresses a missing revocation list. A client application certificate that is
not accepted is rejected at **OpenSecureChannel** (CreateSession is still checked as defense-in-depth). On a session with SecurityPolicy None the server ignores the certificate a client sends in CreateSession, as Part 4 §5.7.2.2 requires: the trust list does not refuse it, and `Session.ClientCertificate` is nil.

```go
caDER, _ := os.ReadFile("client-ca.der")
s, _ := server.New(
    server.WithClientTrustList(&ua.TrustListDataType{
        TrustedCertificates: [][]byte{caDER},
        TrustedCrls:         [][]byte{crlDER}, // of the CA, current
    }),
    // ...
)
```

- **A certificate of a CA needs the current revocation list of each CA of its
  chain** (OPC 10000-4 §6.1.3 Table 100, Find Revocation List), also when the
  certificate itself is in the list. Without it, and once its nextUpdate has
  passed, the client is refused at the next connection, renewal and session. A
  self-signed certificate in the list needs none. **Read the lists again before
  their nextUpdate**, see [below](#certificates-of-open-connections).
- `WithClientCertificateTrustList(certs...)` has no revocation lists. It is
  enough for self-signed certificates; for a CA give the lists with
  `SetClientTrustList` or use `WithClientTrustList`.
- **Suppression** is per server and for an unknown status only:
  `WithTrustListValidation` (application certificates),
  `PushManagement.HTTPSTrustListValidation`, `UserTokenTrustListValidation` and
  `CertificateGroup.TrustListValidation` take
  SuppressRevocationStatusUnknown, for the certificate, and
  SuppressIssuerRevocationStatusUnknown, for its issuers (OPC 10000-12
  §7.8.2.10). A certificate on a revocation list, an outdated one too, is
  refused in any case. Each suppressed error is logged at Warn and reported as
  AuditCertificateRevokedEventType with Status true.
- **What the client is told.** `Bad_SecurityChecksFailed` for a certificate
  that is not trusted, is revoked, has an unknown revocation status or an
  incomplete chain ("If this check fails on the Server side, the error
  Bad_SecurityChecksFailed shall be reported back to the Client", Table 100);
  validity, usage and URI errors have their own StatusCode. The detail is in
  the log, in `Rejection.Status` of the `SessionObserver` and in the audit
  events: an AuditCertificateEventType subtype, named by the message of the
  service event and the CertificateErrorEventId of
  AuditOpenSecureChannelEventType. The new certificates of push management
  have these events too, named by the message of the
  CertificateUpdateRequestedAuditEventType.
- **User certificates** (X.509 user identity tokens) have the trust list and
  the options of the DefaultUserTokenGroup of push management. The client is
  told `Bad_IdentityTokenRejected` (§5.7.3.3), the audit events have the
  detail, also for a certificate that does not parse or whose key does not fit
  the policy. Without push management `WithX509UserValidator` decides.

A `WithClientCertificateValidator` decides for itself; the StatusCode it
returns is mapped as above. It is a **delegated** decision: it replaces the
validation against the trust list, so it makes the checks of Table 100 itself
(the chain to a trusted certificate, validity, certificate usage and the cA
flag, revocation); `WithClientCertificateCAFlag` and
`WithStrictClientCertificateUsage` do not apply to it, and `New` refuses them
with it. The
server makes the checks that do not depend on trust whatever it answers: the
signature of OpenSecureChannel that proves the possession of the key, the
certificate of CreateSession being that of the SecureChannel, and the
ApplicationUri of the certificate (Part 4 §5.7.2). A certificate it accepts is
that of a trusted application. `WithPushManagement` validates against its trust
list.

| Configuration | Application certificate of a client (SecurityPolicy other than None) | Role TrustedApplication |
|---|---|---|
| Nothing (default since v1.50.0) | validated against an empty trust list: refused until `SetClientTrustList` gives one | for the certificates the list accepts |
| `WithClientTrustList`, `WithClientCertificateTrustList` | validated against the list | for the certificates the list accepts |
| `WithPushManagement` | validated against the trust list of the DefaultApplicationGroup | for the certificates the list accepts |
| `WithClientCertificateValidator` | what the validator decides (delegated) | for the certificates it accepts |
| `WithInsecureAcceptUntrustedClientCertificates()` | accepted without validation | never |

#### Accepting untrusted client certificates

`server.WithInsecureAcceptUntrustedClientCertificates()` makes a server accept
the application certificate of every client, as servers without a trust list did
before v1.50.0. Use it only where the users are authenticated and the network
restricts who connects, and only until the trust list is configured:
"applications shall never communicate with another application that they do not
trust" (Part 4 §6.1.3).

- It restores the decision of trust only. The signature of OpenSecureChannel,
  the certificate of CreateSession being that of the SecureChannel, and the
  ApplicationUri of the certificate are still checked (Part 4 §5.7.2), and
  SecurityPolicy None is unchanged.
- A session whose certificate was accepted this way does not get the Role
  TrustedApplication, whatever the `RoleMapper` returns; Application rules of
  the managed RoleSet do not match it.
- `Server.Start` logs a warning that names the option.
- It cannot be combined with a trust list, `WithClientCertificateValidator` or
  `WithPushManagement`: `New` fails.
- The server has no trust list for `SetClientTrustList` to replace.

### Certificate Usage

The client validates the uses of the application instance certificate of the
server, and the server those of a client, with the step Certificate Usage of
OPC 10000-4 §6.1.3 Table 100, against OPC 10000-6 §6.2.2 Table 50. They do so
whenever they validate the certificate: when a SecureChannel is opened and its
SecurityToken renewed, at CreateSession, when the client connects again, and
for a certificate the client takes from the endpoints it fetches again. Both
use one implementation, with the role of the peer:

| Use | RSA | ECC |
|---|---|---|
| keyUsage digitalSignature | required | required |
| keyUsage nonRepudiation, keyEncipherment, dataEncipherment | required | not required |
| keyUsage keyCertSign | if self-signed | if self-signed |
| extendedKeyUsage | serverAuth for a server, clientAuth for a client (anyExtendedKeyUsage is accepted) | not required |
| basicConstraints | cA FALSE; TRUE only for backward interoperability, below | same |

"This error may be suppressed unless the Certificate indicates that the usage
is mandatory" (Table 100). These are refused always, with
`Bad_CertificateUseNotAllowed`, or `Bad_CertificateIssuerUseNotAllowed` for an
issuer, which the server tells the client:

- a **critical** keyUsage or extendedKeyUsage that lacks a use of the table.
  `crypto/x509` marks keyUsage critical: a self-signed certificate made with
  `x509.CreateCertificate` needs `x509.KeyUsageCertSign`;
- a keyUsage, critical or not, without digitalSignature or, with an RSA key,
  keyEncipherment: the SecureChannel signs with the key, and encrypts the
  OpenSecureChannel messages with an RSA key "even if the SecurityMode is
  Sign" (OPC 10000-6 §6.7.4);
- an issuer of the chain without the authority of a CA
  ([which certificates issue certificates](#which-certificates-issue-certificates)).

The others, a non-critical extension that lacks a use or a missing one, are
suppressed: the certificate is accepted and each error is logged at Warn and
reported, by the server as an AuditCertificateMismatchEventType with Status
TRUE (with `WithAuditing`) and a `server.SecurityCertificateWarning`, by the
client as an `opcua.SecurityEventCertificateWarning`.
`opcua.StrictServerCertificateUsage()` and
`server.WithStrictClientCertificateUsage()` refuse them too.

**The cA flag.** "The cA flag shall be FALSE for any ApplicationInstance
Certificate, however, TRUE shall be accepted to ensure backward
interoperability when validating ApplicationInstance Certificates, if
revocation checks are enabled. If revocation checks are disabled then a
Certificate with the cA flag set to TRUE should not be accepted" (Table 50).

| Certificate | `CAFlagAcceptWithRevocation` (default) | `CAFlagAccept` | `CAFlagRefuse` |
|---|---|---|---|
| cA FALSE | validated | validated | validated |
| cA TRUE, revocation checked | accepted with a warning | accepted with a warning | `Bad_CertificateUseNotAllowed` |
| cA TRUE, revocation not checked | `Bad_CertificateUseNotAllowed` | accepted with a warning | `Bad_CertificateUseNotAllowed` |

The revocation is checked unless SuppressRevocationStatusUnknown is set
(`opcua.TrustListValidation`, `server.WithTrustListValidation`, the options of
the DefaultApplicationGroup of push management), and on the client only with a
`TrustList`: `TrustedCertificates` has no revocation lists. The policy is set
with `opcua.ServerCertificateCAFlag` and `server.WithClientCertificateCAFlag`.
A certificate accepted with the flag is logged at Warn ("it shall write a
warning to the log") and reported as a warning event with Status Good. It is
never an issuer: a certificate that its key signed is refused, trusted or not.

### Certificates of Open Connections

"ApplicationInstanceCertificates verification shall be executed every time the
SecurityToken is renewed for a SecureChannel" (OPC 10000-4 §6.1.7). Client and
server do it on opc.tcp and opc.wss: the client validates the server
certificate before it sends the renewal (at three quarters of the token
lifetime, 45 minutes by default, `opcua.Lifetime`), the server the client
certificate before it answers it. It is the validation of a new connection,
with the current trust list, the current time and the options in force, so a
certificate, an issuer or a revocation list that has expired, and a certificate that was revoked, end the connection at the next
renewal. There is no option to leave the check out other than those that
validate less to begin with (`InsecureSkipVerify`, no server validator). A client
refuses a renewal that is answered for another SecureChannel.

A certificate that is no longer accepted closes the channel: applications
"shall never communicate with another application that they do not trust"
(§6.1.3).

| Event | Client | Server |
|-------|--------|--------|
| Renewal of the SecurityToken | Validates the server certificate, with `OnUntrustedCertificate` where set; a refusal closes the connection and no renewal is sent | Validates the client certificate (trust list or `WithClientCertificateValidator`); a refusal sends the Error message, closes the connection and drops the requests that still wait |
| Trust list replaced | `Client.SetTrustList` validates the current connection and closes it on a refusal | ApplyChanges and ResetToServerDefaults of push management, `SetClientTrustList` and `SetGroupTrustList` validate every open channel; one that is refused gets the responses to the requests already received (at most 5 s) and is closed. Sessions and subscriptions live on until they time out (OPC 10000-12 §7.10.9: "Servers may close SecureChannels without discarding any Sessions or Subscriptions"). A session of opc.https or opcua+uajson, which has no channel to close, is closed with its subscriptions; so is one whose X.509 user a changed user trust list refuses ("the Session and associated Subscriptions are closed", §7.10.9), unless the certificate of the user only expired, which ends the identity and not the session (`WithIdentityExpiryDelay`) |
| Certificate trusted again, or replaced | With AutoReconnect, connects again, see below | Accepts the next OpenSecureChannel; the session can be activated on it |

A validator of the application (`WithClientCertificateValidator`) that changes
its mind takes effect for open channels at their next renewal, and for sessions of
opc.https at their next hourly check or activation.

**Reconnecting after a security failure.** With AutoReconnect a client that
closed the connection, or whose connection the server closed for its
certificate, reconnects every `ReconnectInterval`. "In case of security
failures, the Client shall use the GetEndpoints Service to fetch the most up
to date security information from the Server" (§6.7): before each attempt it
reads the endpoints and takes the certificate of the one with its
SecurityPolicy and SecurityMode, as a candidate, when

- it names the ApplicationUri the client knows: that of `SecurityFromEndpoint`,
  or else the one of the certificate the server proved to own in the first
  session, if that names one only (OPC 10000-6 §6.2.2). The answer to
  GetEndpoints, which comes without security, never tells it;
- it names the host of the endpoint URL; and
- it passes the validation of every connection: trust, validity, revocation
  and usage.

A certificate that does not is refused, with a warning in the log. The client
connects with the candidate, which validates it again and lets the server
prove that it has the key, but goes back to the certificate and the endpoint
list it had until a CreateSession succeeds. So the client recovers when the
server installs a certificate it accepts, or when `SetTrustList` gives it a
list that accepts the present one; until then every attempt fails. A client
pinned to one certificate trusts only that (`TrustedCertificates` or
`TrustList` without its CA): no other passes the validation. A client with
`InsecureSkipVerify` has nothing to accept another certificate by and keeps
the one it was given. A client whose own certificate was replaced or revoked
needs a new `Client` with the new one, and so does one whose server has
another ApplicationUri or host name now.

**Operating a trust list with revocation.** The library does not fetch trust
lists in the background and does not excuse a missing or expired revocation
list because the GDS cannot be reached: a connection whose revocation status
becomes unknown ends at the next renewal
(`Bad_CertificateRevocationUnknown`, `Bad_CertificateIssuerRevocationUnknown`),
unless `TrustListValidation` or `WithTrustListValidation` suppresses that bit. The application therefore

- reads the trust list from the GDS periodically, well before the first
  nextUpdate of its lists and at least every `UpdateFrequency` the GDS gives
  (`gds.PullClient.ReadTrustList`), and passes the whole list to
  `Client.SetTrustList` and `Server.SetClientTrustList`
  (`Server.SetGroupTrustList` for another group), or pushes it to the server;
- replaces it in one call. These calls and ApplyChanges swap the whole list
  at once, so a validation uses either the old or the new one. Pull into a new
  `ua.TrustListDataType` and do not change one that was passed: a failed pull
  leaves the current list in use;
- monitors the nextUpdate of every revocation list, and the validity of the
  certificates and CAs, and alerts while there is time to reach the GDS:

```go
for _, der := range slices.Concat(tl.TrustedCrls, tl.IssuerCrls) {
    crl, err := x509.ParseRevocationList(der)
    if err != nil || time.Until(crl.NextUpdate) < 24*time.Hour {
        alert("revocation list expires soon or does not parse", err)
    }
}
```

- after a revocation replaces the certificate (`gds.PullClient.Enroll`, or
  UpdateCertificate for a server); the peers that see the new one connect
  again as above.

On opc.https, and on opc.wss with opcua+uajson, TLS protects the connection
and there is no SecurityToken to renew. The server validates the application
certificate of a session when the session is created, when it is activated again (the
client connected again), every hour ("should execute ApplicationInstanceCertificate
checks for the Session at a rate used for SecureChannel renewals", §6.1.7; an hour
is the longest SecurityToken the server gives), and when the trust list is replaced.
A refused one closes the session and its subscriptions. TLS connections that are kept,
TLS sessions that are resumed and the age of the session make no difference.

The client validates the server certificate of an opc.https session, the one of the
CreateSession response, at the rate of renewals too (75 % of `Lifetime`, by default
every 45 minutes), at `SetTrustList`, and when it activates the session again. A
refusal closes the connection, as that of a renewal does. The client resumes a TLS
session only when the `TLSConfig` of the application has a `ClientSessionCache`.
crypto/tls does not call `VerifyPeerCertificate` on a resumed connection: checks of
the application's own on the TLS certificate belong in `VerifyConnection`.

### Skipping Validation (Development Only)

For development and testing with self-signed certificates where you don't have the CA:

```go
c, _ := opcua.NewClient(endpoint,
    opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
    opcua.Certificate(cert),
    opcua.PrivateKey(key),
    opcua.InsecureSkipVerify(),
)
```

> **Warning:** `InsecureSkipVerify` disables all certificate validation. The certificate is still parsed for its public key, but trust chain, expiration, and usage are not checked. Never use this in production.

`Client.PeerCertificate` returns the server certificate of the active
secure channel as the client last checked it (when it opened the channel,
renewed its SecurityToken or got a new trust list): the
certificate, the security mode and policy, whether it was validated
(`Verified`, false with `InsecureSkipVerify`, for an accepted certificate
that is not trusted, or without message security)
and the ApplicationUri its URI SAN was checked against (OPC 10000-6
§6.2.2). A reconnect opens a new channel, validated anew, possibly with a
renewed certificate: read it again for each use.

---

## Reverse Connect

With reverse connect the server opens the TCP connection to a listening
client ([client guide](client-guide.md#reverse-connect),
[server guide](server-guide.md#reverse-connect)). That changes who exposes a
port, not how the two applications authenticate each other, but it adds an
unauthenticated message in front of the usual exchange. Keep the following in
mind.

**The ReverseHello message proves nothing.** It carries a ServerUri and an
EndpointUrl in plain text and is neither signed nor encrypted. Anyone who can
reach the client's listener can send one with any content. go-opcua uses it
only to decide which waiting client gets the connection; the server is
authenticated afterwards, as on every connection, by its certificate when the
secure channel is opened.

- Use `Sign` or `SignAndEncrypt` and validate the server certificate
  (`TrustedCertificates`). With `SecurityPolicy#None` a reverse connection
  gives no assurance about who connected: whoever reaches the listener first
  with the expected ServerUri is the server. The same is true for an outgoing
  None connection that is redirected, but here the peer does not even have
  to intercept anything.
- With security, the client additionally requires the announced ServerUri
  to be the ApplicationUri (URI subject alternative name) of the server
  certificate it is configured with, and fails with
  `errors.ErrReverseHelloRejected` otherwise. A connection announced by one
  application can therefore not be taken for the connection to another, even
  when both hold certificates the client trusts. `InsecureSkipVerify`
  disables this check along with all other certificate validation.
- The server certificate cannot be learned from the connection itself
  before the channel is opened. Obtain the endpoint description, and with it
  the certificate, through `GetEndpoints` over a reverse connection, or
  provision the certificate out of band, and pin it with
  `TrustedCertificates`. An endpoint description fetched over an unsecured
  reverse connection is exactly as trustworthy as one fetched over an
  unsecured outgoing connection: validate the certificate it contains
  against your trust list rather than trusting it because it arrived.
- State the ServerUri you expect with `ReverseServerURI`. It is not a
  security boundary by itself, but it keeps misdirected servers out and is
  what selects the right connection on a shared listener.

**The client now listens.** An open port is attack surface the client did
not have before.

- Bind the listener to the interface the servers come from, not to all
  interfaces, and restrict the source addresses with a firewall.
- The listener reads at most one message of at most 8208 bytes (two strings
  of up to 4096 bytes, the limit of Part 6) from a peer before it decides,
  and refuses anything else, so a peer cannot make it allocate or parse more.
- `uacp.ReverseListenerConfig` bounds what unauthenticated peers can hold:
  `HelloTimeout` (10 s) for delivering the ReverseHello, `MaxHandshakes` (16)
  connections that have not announced themselves, `MaxPending` (16) announced
  connections waiting for a client; a newer connection of the same server
  replaces the older one. `Filter` admits only known ServerUris. Refused
  peers are told that they were refused, not why.
- A connection that was announced and then goes silent is only discovered
  when a client tries to use it. The client gives it at most the `HelloTimeout`
  and half of what is left of its `DialTimeout` to answer the Hello, and then
  takes another one or waits for the server to connect again, within its
  `DialTimeout`.

**The server connects out.** `WithReverseConnect` targets are configuration:
the server sends its ApplicationUri and endpoint URL to whatever answers at
that address.

- Configure targets by an address you control. The announcement contains
  nothing secret, but a peer at a wrong address learns that the server exists
  and can try to open a secure channel, where it is subject to the same
  checks as any client: the trust list (`WithClientTrustList`), user
  authentication, and the access controller.
- The number of connections a target can keep in use is limited
  (`ReverseConnectMaxConnections`), and failed attempts back off, so a peer
  at the target address cannot make the server open connections without
  bound.
- Reverse connect does not replace the server's own endpoint: the server
  still listens. If it must not be reachable from outside, that is for the
  firewall to enforce.

---

## Discovery

The discovery roles of a server are opt-in, and each widens what the network
learns about the server or what the network can tell its clients.

### Who may register with a Local Discovery Server

A registration decides what `FindServers` tells clients: whoever can register
can point clients at a server of their choosing, replace the entry of a real
server, or remove it. A go-opcua discovery server (`WithLocalDiscoveryServer`)
therefore accepts `RegisterServer` and `RegisterServer2`

- only on a SecureChannel with Sign or SignAndEncrypt that was opened with a
  client certificate (`BadSecurityModeInsufficient` otherwise; the channels of
  opc.https and opcua+uajson have no client certificate and count as
  without security, also with `LDSSkipServerURICheck`), and
- only for the `ServerUri` that is an application URI of the certificate the
  channel was opened with (`BadServerUriInvalid`): an application can register
  and unregister itself, nobody else.

Which certificates can open a secured channel at all is decided by
`WithClientTrustList`. Without a trust list no certificate is trusted (since
v1.50.0); with `WithInsecureAcceptUntrustedClientCertificates` every
certificate is accepted, and the two rules above only prove that the registrant
holds the private key of *some* certificate with that URI.

| Option | Effect | Use |
|--------|--------|-----|
| `LDSAllowInsecureRegistration()` | Registration without security: anybody who reaches the port can add, replace and remove servers | Tests, closed lab networks, servers without certificates |
| `LDSSkipServerURICheck()` | A certificate may register any `ServerUri`; a certificate is still required | A gateway registering the servers behind it |
| `LDSMaxRegisteredServers(n)` | Bounds the table (default 1024) | Limits what a registrant can make the server hold |

Other things a discovery server takes from a registrant: the discovery URLs
(returned to clients verbatim; at most 16 per server; all strings of a
registration together at most 16 KiB, `Bad_RequestTooLarge`), and a semaphore file
path, whose **existence the discovery server checks** on its own file system
with the rights of the server process. A registrant can thus probe whether a
path exists. This is how the specification defines the mechanism; do not run
a discovery server with insecure registration where that matters. A path on
another host (UNC) counts as missing: the server connects to no host that a
registrant chooses. A file system that does not answer within 2 seconds holds up
nothing else: at most 8 files are looked at at the same time, and a file that
cannot be looked at neither admits nor removes a registration.

`FindServers`, `FindServersOnNetwork` and `GetEndpoints` are answered without
security and without a session, as the specification requires: what a
discovery server knows is public to everybody who can reach it.

### Registering with a discovery server

A server with `WithDiscoveryRegistration` opens a channel to the discovery
server with its own certificate: it takes the most secure endpoint of the
discovery server that one of its certificates fits (an RSA certificate for
the RSA policies, an ECDSA, Ed25519 or Ed448 one for the ECC policies). It refuses to register without security
unless `RegisterInsecure()` is given, and then still prefers a secured
endpoint if both sides have one. **The certificate of the discovery server
is not validated by default**: a party that can impersonate the discovery
server learns the registration (application URI, names, discovery URLs,
capabilities, which are public on a real discovery server anyway) and can
make the registration go nowhere. Set `RegisterCertificateValidator` to pin
or verify the certificate where that matters.

### Multicast discovery (mDNS)

`WithMulticastDiscovery` announces the server to everybody on the local
network segment (name, host name, port, path, capabilities, IP addresses of
the interface), answers their queries, and fills the `ServerOnNetwork` table
from what others announce. mDNS has no authentication:

- **Exposure.** The announcement makes the server easy to find for anyone on
  the segment. Restrict it with `MulticastInterfaces` to the networks where
  discovery is wanted; it is off unless enabled.
- **Trust.** Anyone on the segment can announce a server, including one that
  imitates the name of a real one. `FindServersOnNetwork` reports
  announcements, not verified facts. A client must treat a discovery URL from
  it like any other unverified address: fetch the endpoints, validate the
  server certificate (`TrustedCertificates`) and its application URI, and
  only then send credentials. Announced data is checked for well-formedness
  (host name characters, UTF-8, lengths) before it is handed to clients, the
  table is bounded (`MulticastMaxServersOnNetwork`), and an announcement
  cannot displace the record of the server itself or of a server registered
  with it.
- **Input handling.** The DNS decoder checks every length and offset, rejects
  forward and looping compression pointers, and is fuzzed. Packets from
  sources that are not on the local link of the receiving interface are
  dropped (RFC 6762 §11).
- **Client.** `opcua.NewNetworkBrowser` reads the same announcements. It
  announces nothing, its table is bounded (`MaxServers`), and a discovery URL in
  it is a hint as well.
- **Port.** mDNS uses UDP 5353, shared with Avahi/Bonjour if they run.

## Connection and Message Limits

Before a secure channel is open, and on a channel without security, a peer is not authenticated. These bounds apply to client and server alike; [Capacities](server-guide.md#capacities) of the server guide lists every limit with its default, its option, its share for a client and its counter:

- **Opening a channel.** A connection accepted by a server's listener has 10 s for the HEL/ACK handshake and then 10 s more to send its OpenSecureChannel request, to its final chunk; a connection that does neither is closed.
- **OpenSecureChannel messages.** At most 16 chunks, all secured with the same policy and the same sender certificate; with encryption, at most 32 blocks of the key per chunk and 64 in all the chunks that are received before one is answered. A server channel keeps the 3 newest SecurityTokens.
- **Partial messages.** A channel collects the chunks of at most 16 messages at a time, holding together at most twice the largest message it accepts (`MaxMessageSize`, or `MaxChunkCount` chunks of the receive buffer when `MaxMessageSize` is 0); a chunk counts 256 bytes more than its body. A peer that goes over either loses the connection (`Bad_TcpMessageTooLarge`, Part 6 §7.1.5). `MaxChunkCount` and `MaxMessageSize` still bound each message.
- **Nesting.** UA Binary values nest Variant, DataValue, DiagnosticInfo and ExtensionObject at most 100 levels deep (`ua.MaxBinaryNestingDepth`), as the JSON and XML codecs do; deeper values fail with `Bad_EncodingLimitsExceeded`.
- **Memory.** The values of a UA Binary message take at most 16 bytes of memory for each byte of the message and 16 MiB more ([encodings.md](encodings.md#limits-and-hostile-input)); a message beyond it fails with `Bad_EncodingLimitsExceeded`.
- **Lengths.** The length of a String, ByteString or ExtensionObject body is compared with the bytes that follow it, as an unsigned number, before the value is read, so a 32-bit build takes the same lengths as a 64-bit one. A Variant array has at most `ua.MaxVariantArrayLength` elements and never more than bytes follow its length (every element takes at least one byte); it is refused before it is allocated, and its decoding stops at the first element or dimension that does not decode.
- **Requests in flight.** A server takes 256 requests of a channel at a time (`WithMaxPendingResponses`). The clients of `opc.https` and `opcua+uajson` share a channel: there it is 256 of each Session that was activated on the channel, and of the other requests of each network address. Sessions have 4096 of a channel together and the others 1024, apart from each other, so that Sessions keep nobody from GetEndpoints and CreateSession. As many again wait for their turn, in their order; more are refused with `Bad_ResourceUnavailable`. A request whose client has gone gives its place back when the server has answered or dropped it.
- **Requests in flight of the server.** Over all connections and transports together the server has at most `WithMaxConnections` × `WithMaxPendingResponses` requests (256000) and about 1 GiB of requests in flight (`WithMaxRequestsInFlight`, `WithMaxRequestBytesInFlight`). A request is admitted before it is decoded, with the most that a message of its length usually takes in memory (256 bytes for each byte, up to 17 for each and 16 MiB), and counts with what it did take once it is decoded (`ua.DecodeServiceMemory`); a message that takes more than was counted is dropped and decoded again once there is room. Beyond either limit a request waits and its connection is not read; each wait counts as `request_backpressure`. Nothing is refused, but on `opc.https`, where a request without memory for 10 s gets the HTTP status 503. A connection (on `opc.https` and `opcua+uajson` a Session or network address, for the bytes the network address) below its fair share of the limit is admitted up to twice the limit, and its first request always when it counts with at most 1 MiB, so that one client whose requests the application holds cannot keep the others out. The memory of requests, decoded or being decoded, is thus bounded by twice the limit plus about 1 MiB per connection and one larger message ([server guide](server-guide.md#requests-in-flight)).
- **Connections.** A server has 1000 SecureChannels, 1000 connections of `opc.https` and 1000 of `opcua+uajson` (`WithMaxConnections`). At the limit a new one takes the place of the oldest unused SecureChannel that has no Session (Part 4 §5.6.2.1), or of the connection that has had no request for the longest time. Without one, on `opc.tcp` and `opc.wss`, the new connection gets `Bad_TcpServerTooBusy`; it is closed on the others. A listener has 256 connections in the handshake (TLS, WebSocket, HEL/ACK); the oldest of them makes room. One source of clients (an IPv4 address, an IPv6 /64, all clients without a usable address together) has a share of these: `WithMaxConnectionsPerSource`, by default an eighth (125), and an eighth of the HEL/ACK handshakes: when all 256 places are taken, a new connection of a source at its share takes the place of the oldest of its own, and one of another source that of the oldest of the source with the most. At its share a source makes room from its own connections only, and at the limit of the server a connection of another source makes room only once it has been open for 10 s.
- **Sessions per source.** One source has `WithMaxSessionsPerSource` of the sessions, by default an eighth of `WithMaxSessions` (12 of 100), activated or not: authenticating does not lift it. At it a CreateSession closes a session of its own source that is not activated, or one whose channel is gone, or fails with `Bad_TooManySessions`. A session of another source that is not activated is closed for a new one only after 10 s.
- **Dead peers.** Every accepted and every reverse connection has TCP keep-alive (15 s idle, 5 s between 3 probes) and, on Linux, `TCP_USER_TIMEOUT` of 30 s; responses have the write timeout, at most 60 s. A client that reconnects from the same address is admitted once its previous connection is detected closed, within about 30 s.
- **Audit before authentication.** With auditing, the audit events and `OnRejected` reports of requests made before authentication are paced: 128 a second, a source an eighth (`WithUnauthenticatedAuditRate`). Those beyond are counted and reported together in a summary audit event within 10 s; a None channel beyond it is closed. The event history is written off the goroutines that serve clients, through bounded queues, and the `Historian` keeps these audit events apart, so they never displace those of authenticated clients.
- **HTTPS.** 10 s for the headers of a request and 10 s for its body, of a request that is refused too. 64 requests of one network address and 512 in all are read and decoded at the same time; more get the HTTP status 503. Every answer has the response write timeout (`WithResponseWriteTimeout`).
- **Padding.** The padding sizes of a decrypted chunk are checked against its length; a chunk that does not hold them fails with `Bad_SecurityChecksFailed`.
- **Asymmetric cryptography.** A server spends at most 200 tokens a second, after a burst of 2400, on the asymmetric cryptography of clients that have not authenticated yet (`WithHandshakeRate`, below).

### Asymmetric cryptography before authentication

An OpenSecureChannel request, the signatures of CreateSession and
ActivateSession and a TLS handshake cost the server far more CPU than the
client needs to send them. `WithHandshakeRate(perSecond, burst)` paces that
work with one token bucket for all listeners of the server:

- What takes a token: each chunk of an OpenSecureChannel request that issues or renews a token with a policy other than None, before it is decrypted and verified; a CreateSession on a secured channel, before the client certificate is validated and the response signed; an ActivateSession on a secured channel or with a user identity token, before its signatures are verified and the token decrypted; a TLS handshake of `opc.https` and `opc.wss`, once the ClientHello has arrived.
- Waiting, not withdrawing. What finds no token waits for one. A new connection waits up to 10 s, the time it has to open its secure channel; then its OpenSecureChannel is answered with `Bad_TcpServerTooBusy` and the connection closed ("A Server can control the how frequently a Client reconnects by waiting to return this error", OPC 10000-6 §7.1.5), its TLS handshake fails, or its CreateSession fails with `Bad_ResourceUnavailable` (OPC 10000-4 §7.38.2, Table 178), after at most its TimeoutHint. An open secure channel or a session is never closed for the bound.
- Priority. Renewals of open secure channels and ActivateSession go before new connections and may use the last eighth of the burst, which new connections cannot use alone. While new connections wait they get every second token, out of that eighth too, so that no number of ActivateSession requests keeps them out. A renewal is never refused: after 10 s it goes ahead and the bucket goes into debt. ActivateSession fails with `Bad_ResourceUnavailable` after up to 10 s; the session stays.
- Share of a source. Those that wait get the tokens in turn by source (an IPv4 address, an IPv6 /64), among the new connections and among the others: a source with many that wait gets no more of them than one with a single one, while a source alone gets all of them. A request of `opc.https` or `opcua+uajson` takes the turn of its network address.
- Without parallel sessions (`WithParallelSessions(false)`) CreateSession and ActivateSession do not wait: the requests of all sessions are handled one after the other.
- Waits and refusals are counted as `handshake_delayed` and `handshake_refused` ([OBSERVABILITY.md](../OBSERVABILITY.md#resource-limits)).

The server's CPU time per operation, measured on an Apple M1 (8 cores,
GOMAXPROCS 8, Go 1.27.4; `go test -run '^$' -bench 'BenchmarkServer(OpenSecureChannel|SessionSignatures)' ./uasc/`
and `-bench BenchmarkTLSHandshake ./server/`), RSA-2048 and the curve of the
policy, SignAndEncrypt, without trust-list validation:

| Policy | OpenSecureChannel issue | renew | CreateSession signature | ActivateSession verification |
|---|---|---|---|---|
| Basic256Sha256 | 8.8 ms | 7.4 ms | 1.7 ms | 0.08 ms |
| Aes128_Sha256_RsaOaep | 7.9 ms | 6.8 ms | 1.4 ms | 0.10 ms |
| Aes256_Sha256_RsaPss | 8.6 ms | 7.4 ms | 1.4 ms | 0.13 ms |
| ECC_nistP256 | 0.84 ms | 0.66 ms | 0.08 ms | 0.14 ms |
| ECC_nistP384 | 3.4 ms | 2.8 ms | 0.24 ms | 0.74 ms |
| ECC_brainpoolP256r1 | 11.6 ms | 13.6 ms | 3.8 ms | 7.4 ms |
| ECC_brainpoolP384r1 | 34.9 ms | 34.7 ms | 6.6 ms | 14.1 ms |
| ECC_curve25519 | 0.78 ms | 0.75 ms | 0.08 ms | 0.08 ms |
| ECC_curve448 | 2.1 ms | 2.0 ms | 0.23 ms | 0.22 ms |

A full TLS handshake took 2.9 ms with an RSA-2048 certificate and 1.4 ms with
P-256, client and server together. Under a sustained load of new RSA-2048
secure channels the server opened about 500 to 600 channels a second; a Read of an established session meanwhile took 19 ms
(median) and up to 2.7 s, against 0.5 ms and 9 ms (99th percentile) without
them. With the default bound the server opened 200 a second and the Read took
0.6 ms (median) and 26 ms (99th percentile). The machine was shared with
other work during these runs: the figures show the proportions, not the
capacity of an M1.

The defaults follow from these figures:

- **Rate 200 a second.** 200 RSA-2048 OpenSecureChannel requests a second are about 1.7 CPUs, a fifth of the machine measured; 200 with ECC_nistP256 a sixth of a CPU. With the Brainpool policies the same rate costs several CPUs: a server that offers them on a small machine sets a lower rate.
- **Burst: 2 per connection of `WithMaxConnections` and 4 per session of `WithMaxSessions`** (2400 with their defaults). After a restart every client reconnects at once: 1000 OpenSecureChannel requests and 100 sessions created and activated are 1200 tokens, half the burst. They do not wait; neither do the retries of clients whose first attempt failed. A server configured for more connections or sessions gets a burst to match.

Zero or a negative value selects the default; there is no setting without a
bound.

## Sessions and SecureChannels (Server)

A session belongs to the SecureChannel it was created on and, after that, to
the channel of its last successful ActivateSession (Part 4 §5.7.3). The server
serves the requests of a session only on that channel; on any other channel
they fail with `Bad_SecureChannelIdInvalid`, CloseSession included. The client
certificate of CreateSession has to be the one the client opened the channel with,
issuers aside (`Bad_SecurityChecksFailed`; Part 4 §5.7.2.2: "the Server shall verify
that this ApplicationInstanceCertificate is the same as the one it used to create the
SecureChannel"), on opc.tcp and opc.wss. With SecurityPolicy None it is ignored. On
opc.https the channel has no application certificate, and the TLS certificate may be
another one (§6.1.8): there the certificate of CreateSession is validated, and the
ClientSignature of ActivateSession proves its key. The first
ActivateSession has to come over the channel of CreateSession. A client that
lost its channel moves the session to a new one with ActivateSession, which
the server accepts when the new channel has the same security policy and mode,
was opened with the same client certificate, and the user identity is the same
user (`Bad_IdentityChangeNotSupported` otherwise; Part 4 §5.7.3.1). An
anonymous session of a channel with mode Sign does not move: ActivateSession
over a new one fails with `Bad_IdentityTokenRejected` (Part 4 §5.7.3.1). The
client then creates a new session and takes its subscriptions over with
TransferSubscriptions, as go-opcua's client does on its own. "The same user"
is the same ClientUserId (Part 5 §6.4.3): the user name, the subject name of the
user certificate, which may be a renewed one, or the owner of the issued token.

TransferSubscriptions moves a subscription to a session of the same user. An
anonymous client gets one only when both sessions have the same ApplicationUri
and mode Sign or SignAndEncrypt (Part 4 §5.14.7.1): without security anybody can
claim an ApplicationUri and guess a SubscriptionId. Anything else is
`Bad_UserAccessDenied`, and a subscription the session owns already
`Bad_NothingToDo`. A client without security that lost its session recreates its
subscriptions, as go-opcua's client does on its own.

opc.https
and opcua+uajson have one virtual channel per security policy, so there the
session is tied to the policy, and TLS protects the AuthenticationToken.

## Session and Subscription Limits (Server)

A client can open sessions and subscriptions before it has proven anything: CreateSession comes before ActivateSession, and an anonymous user can create subscriptions. The server therefore keeps a bounded number of them:

| Option | Default | Refusal |
|---|---|---|
| `WithMaxSessions(n)` | 100 | CreateSession: the oldest session that is not activated is closed; without one `Bad_TooManySessions` (Part 4 §5.7.2) |
| `WithMaxUnactivatedSessionsPerChannel(n)` | 4 per SecureChannel | CreateSession: the oldest session of the channel that is not activated is closed |
| `WithMaxSubscriptions(n)` | 1024 (all sessions) | CreateSubscription: `Bad_TooManySubscriptions` (Part 4 §5.14.2) |
| `WithMaxSubscriptionsPerSource(n)` | a quarter of `WithMaxSubscriptions` (256) | CreateSubscription: `Bad_TooManySubscriptions`; TransferSubscriptions from another source: the same in the TransferResult |
| `WithMaxSubscriptionsPerSession(n)` | 64 | CreateSubscription: `Bad_TooManySubscriptions`; TransferSubscriptions: `Bad_TooManySubscriptions` in the TransferResult of each subscription beyond the limit |
| `WithMaxSubscriptionLifetime(d)` | 1 hour | None: CreateSubscription and ModifySubscription revise PublishingInterval × LifetimeCount to at most `d` (Part 4 §5.14.2.2, §5.14.3.2) |

The defaults are those of open62541 (`maxSessions`, `maxSubscriptions`, `maxSubscriptionsPerSession`); UA-.NETStandard also allows 100 sessions. The limit of sessions that are not activated per SecureChannel is go-opcua's own. Zero or a negative value selects the default, but is an error for a limit of a source; there is no unlimited setting.

- A CreateSession that is refused for its certificate closes no session.
- A session is kept alive by the requests on its own channel and by an ActivateSession that succeeds. One with 10 ActivateSession requests in a row that fail is closed; its subscriptions stay for their lifetime.
- Every session counts, activated or not. A session frees its place when it is closed (CloseSession, a failed CreateSession) or when its revised session timeout expires; there is no separate time limit for the ActivateSession, so a session that is not activated is kept for its revised session timeout at most.
- A session that is not activated (CreateSession without a successful ActivateSession) can be closed for a new one. A SecureChannel keeps at most `WithMaxUnactivatedSessionsPerChannel` of them: a CreateSession on a channel that has that many closes the one of them created first. A full server closes the session created first of those that are not activated, of any channel: "the Server shall close the oldest Session that is not activated before reaching the maximum number of supported Sessions" (OPC 10000-4 §5.7.2). The oldest is the one created first; requests with the AuthenticationToken of a session keep it from timing out but do not make it newer. The client of a closed session gets `Bad_SessionIdInvalid` for its ActivateSession and creates a new session. An activated session is never closed for this.
- A client that loses its connection leaves its session behind until the session timeout expires (up to 30 minutes). A server full of activated sessions therefore closes the session whose secure channel has been gone longest to make room for a new one. Activated sessions on an open channel are never closed for this, so creating sessions cannot push activated clients out.
- opc.https and UA JSON over opc.wss have no connection that closes, so an abandoned session there looks like an idle one. Their clients share one virtual channel per security policy, so `WithMaxUnactivatedSessionsPerChannel` does not apply to them; `WithMaxSessions` and the oldest session that is not activated do. When no session that is not activated and no session of a closed channel is left, a full server closes the one on these transports that has been unused longest, once it has been unused for 30 s. A client keeps its session by using it more often than that (Publish requests, or a periodic read of the server status); a client that floods CreateSession can push out sessions idle that long. The go-opcua client closes a session it gives up on and waits longer after each `Bad_TooManySessions`, up to 30 s.
- Subscriptions of a session closed with `DeleteSubscriptions=false` keep counting against `WithMaxSubscriptions` until their lifetime expires or another session takes them over, and against the source of their session, but no longer against any session.
- Such a subscription keeps its queues and unacknowledged NotificationMessages for its whole lifetime (Part 4 §5.14.1.1); the server never deletes it earlier to free memory. `WithMaxSubscriptionLifetime` bounds that lifetime when it is granted: one hour by default (the default MaxSubscriptionLifetime of UA-.NETStandard), where the counts alone allow more than 11 years. A durable subscription has the limit of `WithDurableSubscriptions` instead (24 hours by default).
- The limits are published in ServerCapabilities as `MaxSessions`, `MaxSubscriptions` and `MaxSubscriptionsPerSession` (Part 5 §6.3.2), so clients can read them.

Size the limits to the clients you expect: an engineering tool and a few HMIs need far fewer than the defaults, and a smaller limit bounds the memory an unauthenticated client can tie up.

### Per-call and per-session resource limits

| Option | Default | Refusal |
|---|---|---|
| `WithOperationLimits(l)` | 32 per service (a zero field: no limit) | The whole request: `Bad_TooManyOperations` (Part 4 §7.38). Covers Read, Write, Call, Browse / BrowseNext, RegisterNodes / UnregisterNodes, TranslateBrowsePathsToNodeIds, NodeManagement, the MonitoredItem services (SetTriggering: the sum of its links to add and to remove, Part 5 §6.3.11) and HistoryRead / HistoryUpdate |
| `WithMaxSubscriptions(n)` | 1024 | SetPublishingMode, TransferSubscriptions and DeleteSubscriptions with more SubscriptionIds, and more than 1024: `Bad_TooManyOperations` (Part 4 Tables 87, 95 and 98) |
| `WithMaxMonitoredItems(n)` | 100000 (server) | CreateMonitoredItems: `Bad_TooManyMonitoredItems` per item beyond the limit |
| `WithMaxMonitoredItemsPerSource(n)` | a quarter of `WithMaxMonitoredItems` (25000) | as above; TransferSubscriptions from another source: `Bad_TooManySubscriptions` in the TransferResult |
| `WithMaxMonitoredItemsPerSubscription(n)` | 10000 | as above |
| `WithMaxMonitoredItemsPerSession(n)` | 20000 | as above |
| `WithMaxTriggeringLinksPerSubscription(n)` | 4 per monitored item of `WithMaxMonitoredItemsPerSubscription` (40000) | SetTriggering: `Bad_TooManyOperations` for the whole request after which the subscription would have more links (Part 4 §5.13.5.3, Table 73); nothing is changed |
| `WithMaxQueuedPerSession(n)` | 4194304 fields per session, half of it per subscription | The queues of event and data items overflow, see below |
| `WithMaxQueuedBytes(n)` | about 3 GiB for the memory of all subscriptions | The queues overflow; CreateSubscription and CreateMonitoredItems items: `Bad_OutOfMemory`; see below |
| `WithMaxQueuedBytesPerSource(n)` | a quarter of `WithMaxQueuedBytes` (768 MiB), beside the part each subscription has | as above, for the subscriptions of the source; TransferSubscriptions from another source: `Bad_OutOfMemory` in the TransferResult |
| `WithMaxBrowseContinuationPoints(n)` | 10 per session | Browse, BrowseNext: see below |
| `WithMaxQueryContinuationPoints(n)` | 5 per session | QueryFirst: see below |
| `WithMaxContinuationPointBytesPerSession(n)` | about 16 MiB per session for its Browse points, as many for its Query points | Browse: `Bad_NoContinuationPoints` for the operation; QueryFirst: `Bad_OutOfMemory`; see below |
| `WithMaxContinuationPointBytes(n)` | about 128 MiB for the Browse and Query points of all sessions | as above |
| `WithMaxContinuationPointBytesPerSource(n)` | a quarter of it (32 MiB) for those of the sessions of one source | as above |

A source is an IPv4 address, an IPv6 /64, or all clients without a usable address together. With many clients behind one address (a gateway, address translation, tests on 127.0.0.1) raise its limits; the total or more lifts them ([server guide](server-guide.md#many-clients-behind-one-address)).

The values in force are published in ServerCapabilities (`OperationLimits`, `MaxMonitoredItems`, `MaxMonitoredItemsPerSubscription`, `MaxSelectClauseParameters`, `MaxWhereClauseParameters`, `MaxBrowseContinuationPoints`, `MaxQueryContinuationPoints`, `MaxHistoryContinuationPoints`, the last three as UInt16 up to 65535).

- Continuation points (Browse, QueryFirst, HistoryRead) belong to the session that created them: another session gets `Bad_ContinuationPointInvalid`. The session may have another user, other roles or another channel by then: BrowseNext, QueryNext and HistoryRead check the access rights again, and QueryNext reads the values of its QueryDataSets. They stay until the client reads on or releases them or the session ends (Part 4 §7.9); there is no expiry. A session that holds the maximum (10 of Browse, 5 of QueryFirst, 100 of HistoryRead) and needs another loses its oldest of earlier requests. One request gets no more than the maximum: the remaining nodes of a Browse or HistoryRead are `Bad_NoContinuationPoints`, which an operation that is continued (BrowseNext, QueryNext) never is.
- A Browse continuation point keeps the References that are not yet returned (about 70 bytes each beside their names), a Query point the nodes not yet looked at and its ContentFilter. Those of a session hold about 16 MiB of Browse points and as much of Query points at most (`WithMaxContinuationPointBytesPerSession`), those of all sessions 128 MiB together (`WithMaxContinuationPointBytes`). A new point that does not fit frees those of earlier requests of its own session, the oldest first (Part 4 §7.9), never those of another session; when that is not enough it frees none, and the Browse operation is `Bad_NoContinuationPoints` ("all continuation points have been allocated", Part 4 Table 179) while the other operations of the request go on, or the QueryFirst is `Bad_OutOfMemory` (Part 4 Table 178). A BrowseNext or QueryNext is never refused: its next point holds less than the one it continues. These are limits of this library.
- The event queue of an event monitored item holds its revised QueueSize (default 1000 for QueueSize 0, at most 10000). On overflow an `EventQueueOverflowEventType` event marks the loss (Part 4 §5.13.1.5): with DiscardOldest the oldest event is dropped and the overflow event heads the queue, otherwise the new event is dropped. The events of a ConditionRefresh do not count for the QueueSize; they are at most 10000 themselves.
- That QueueSize is at most 2^20 divided by the number of SelectClauses: the fields an event item queues are bounded, not only its events. A panic of the server's code while an event is delivered to an item is logged and does not end the process.
- The queues of the event and data items of a subscription, and the raw values that the AggregateFilters of its items keep, hold at most 2^21 fields together, those of the subscriptions of a session 2^22 (`WithMaxQueuedPerSession`). A data value counts as two fields, and 64 bytes of a large field or value as one more. The last value of a data item, which the next one is compared with, counts too. Beyond that a queue overflows as a full one does, and an AggregateFilter drops its oldest raw values: the next value of its item has the Overflow bit when the QueueSize is greater than 1 (Part 4 §7.38.1). A value that is too large for what an empty queue has left is reported as `Bad_OutOfMemory` (Part 4 §7.38.2), and sampled again after a second or the sampling interval. The queues of a durable subscription are larger in the ratio of `DurableSubscriptions.MaxQueueSize` to 10000. These are limits of this library.
- The triggering links of SetTriggering (Part 4 §5.13.1.6) are bounded per subscription, 4 per monitored item it may have (`WithMaxTriggeringLinksPerSubscription`), where the item limits alone would allow the square of the items. A request after which the subscription would have more is `Bad_TooManyOperations`, "The request could not be processed because it specified too many operations" (Table 73 of §5.13.5.3, Table 178), and changes no link: Table 74 has no operation result for a link refused for a limit. A link to add that exists already, or that the same request removes, is no new link. Removing links, and deleting monitored items, which deletes their links and the links to them (§5.13.6.1, §5.13.1.6), makes room. These are limits of this library.
- The subscriptions of the server hold about 3 GiB together (`WithMaxQueuedBytes`): the queues and raw values above (80 bytes per field), 2.5 KiB per monitored item, 32 bytes per triggering link, and the NotificationMessages kept for Republish (the 10 newest as their notifications, older ones as their encoding). A subscription whose session ended keeps what it holds until its lifetime expires or a client transfers it (Part 4 §5.14.1.1), and a retransmission queue keeps its messages until they are acknowledged or it is full (§5.14.1.1): the budget never takes back what the server accepted. It is kept where something new is accepted. Beyond it a queue overflows as a full one does. While it is used up, CreateSubscription, each item of CreateMonitoredItems and a SetTriggering request that adds links are `Bad_OutOfMemory` ("Not enough memory to complete the operation", Part 4 §7.38.2, Table 178), and a NotificationMessage has at most 64 KiB of notifications, the rest following with MoreNotifications. Each subscription may always use 1/16 of the budget divided by `WithMaxSubscriptions` (about 192 KiB by default), so a party that uses up the rest does not stop the others. The default is above the about 1.7 GiB that 100000 monitored items with full queues of numbers take as it counts them. These are limits of this library.
- A history of a `Historian` (the samples of a node, its modifications, its Annotations, the events of a notifier) has at most 16 MiB of values, or 64 bytes for each value that `EnableNode` or `EnableEvents` asked for if that is more (`Historian.SetMaxBytes`); beyond it the oldest go, as beyond the number of values. A HistoryUpdate of a value larger than all of it is `Bad_OutOfMemory`. Others are served between the values of a large HistoryUpdate.
- The notifications of one NotificationMessage have about 1 MiB together, less for a client that takes smaller responses (the MaxMessageSize and MaxChunkCount of its Hello, the MaxResponseMessageSize of its CreateSession); the rest follows with MoreNotifications. The largest fields of an event that its client cannot take (2 MiB for one that does not say) are `Bad_ResponseTooLarge`.
- An EventFilter has at most 1024 SelectClauses (`Bad_EventFilterInvalid` beyond) and its WhereClause at most 256 elements with 4096 operands in all (`Bad_EventFilterInvalid`), published as MaxSelectClauseParameters and MaxWhereClauseParameters (the elements, as UA-.NETStandard publishes them; OPC 10000-5 §6.3.2). The evaluation of the WhereClause for one event takes at most 2^19 steps, where a step is an element, a compared value or a part of a Like pattern or text; the operators beyond are NULL. The WhereClauses and SelectClauses of the items of one session take at most 2^21 steps for one event, a field one and the IndexRange of a clause as many as its value has bytes; an item left without has an `EventQueueOverflowEventType` event in the place of the event. These are limits of this library.
- HistoryRead at times (ReadAtTimeDetails, ReadAnnotationDataDetails) returns at most 10000 times and about 1 MiB of values per node and response, HistoryRead of events at most 131072 event fields, and processed reads 10000 intervals; for all nodes of one request together about 131072 times or intervals, 16 MiB of values, 2^20 event fields or 16 MiB of event fields with an IndexRange (those beyond them are `Bad_ResponseTooLarge`) and 2^28 steps of the whereClause (a node that needs more is `Bad_TooManyOperations`), of which each node has an equal share and at least one result; the rest follows with a continuation point (Part 11 §6.3: a server "can return fewer results").
- The Comment of a condition Method has at most 64 KiB, the LocaleId included (`Bad_InvalidArgument`, `Bad_OutOfRange` for the argument). This is a limit of this library.
- The audit event of an operation that failed has at most 64 of the arguments of a Call, with null for each of more than 4 KiB, null for a field of more than 64 KiB and for a SourceNode longer than any NodeId may be, and a Message of at most 4 KiB; the functions of `AuditRefusedCalls` and `ObserveRefusedCalls` get the same arguments. These are limits of this library.
- A certificate that a peer presents has at most 16 certificates, itself included, and RSA keys of at most 16384 bits: checked before any signature, by the client and the server (`Bad_CertificateInvalid`). These are limits of this library; the certificates of the trust list are not limited.
- A Publish response carries at most MaxNotificationsPerPublish data and event notifications together, with `MoreNotifications` when more remain.
- Republish and the SubscriptionAcknowledgements of Publish only reach the subscriptions of the calling session (`Bad_SubscriptionIdInvalid` otherwise).
- ContentFilters (Query) and EventFilter WhereClauses have at most 256 elements (`Bad_ContentFilterInvalid` / `Bad_EventFilterInvalid`); an element shared by several operands is evaluated once.

### Query

The Query service set is off by default (`Bad_ServiceUnsupported`): a QueryFirst scans the whole address space. `WithQuery(true)` enables it; a query then only returns nodes the session may browse (`AccessController.CheckBrowse`, AccessRestrictions with ApplyRestrictionsToBrowse), and an attribute the session may not read (`CheckRead`, AccessRestrictions) is returned as the denying StatusCode and is NULL to the filter.

A QueryFirst has at most 100 NodeTypes, and 1000 DataToReturn in all of them (`Bad_TooManyOperations`). A response has the QueryDataSets that make about 1 MiB of values, or for whose paths 2000000 References were looked at, and one at least; the rest follows with the continuation point. The values of a QueryDataSet beyond 16 MiB are `Bad_ResponseTooLarge`, those beyond the References `Bad_QueryTooComplex`. These are limits of this library.

### Files in memory

A client makes a `MemoryFile` at most 16 MiB large (`MaxSize`), and a `MemoryDirectory` has at most 4096 files and directories and 64 MiB of files, with the copies of those that are open for writing (`MaxEntries`, `MaxBytes`, `MaxFileSize`), and paths of at most 4096 bytes: `Bad_ResourceUnavailable` beyond. What the application writes itself is counted and not limited. An `OSFile` or `OSDirectory` has no limit of its own: use a quota of the file system.

---

## Security Checklist

- [ ] Use `MessageSecurityModeSignAndEncrypt` in production
- [ ] Use `Basic256Sha256` or newer policies (no `AllowObsoleteSecurityPolicies` where the server offers better)
- [ ] Use 2048-bit+ RSA keys
- [ ] Include proper SANs in certificates (hostnames, IPs, ApplicationURI)
- [ ] Never use `SecurityPolicy#None` outside development
- [ ] Always pair username/password auth with encryption
- [ ] Set file permissions on private keys (`0600`)
- [ ] Validate server certificates with `TrustedCertificates()` or use `InsecureSkipVerify()` explicitly
- [ ] Select endpoints from the `GetEndpoints` answer by pointer, or give the list with `DiscoveredEndpoints`, so that the client compares it with the CreateSession response; keep `InsecureSkipDiscoveredEndpointsCheck()` for servers whose lists are known to differ
- [ ] On servers, configure `WithClientTrustList` (or the trust list of `WithPushManagement`, which replaces it) when accepting encrypted client connections, with the revocation list of every CA; without one no client application is trusted, and `WithInsecureAcceptUntrustedClientCertificates` is not for production
- [ ] Replace the trust lists of clients and servers before the nextUpdate of their revocation lists, and alert when that fails
- [ ] For `opc.wss` / `opc.https`, give the listeners a TLS certificate the clients trust (`server.TLSConfig`) and require TLS client certificates where the network calls for it
- [ ] Enable `server.EnableUAJSON` only where TLS alone is acceptable protection: wss-uajson always runs at security policy None
- [ ] For reverse connect: use a secured endpoint, pin the server certificate, set `ReverseServerURI`, and bind and firewall the client's listener
- [ ] Implement `AccessController` for fine-grained server authorization
- [ ] Set a WriteMask only on the attributes clients must change
- [ ] Size `WithMaxConnections`, `WithMaxSessions`, `WithMaxSubscriptions` and `WithMaxSubscriptionsPerSession` to the clients you expect, and the limits of a source to how many of them share an address
- [ ] With the Brainpool policies, or on a small machine, lower `WithHandshakeRate` to what its CPUs can do beside the established sessions
- [ ] Keep `WithOperationLimits` and the monitored item limits as small as the clients allow; enable `WithQuery` only where clients need it
- [ ] With `WithPushManagement`, grant SecurityAdmin to authenticated users only and persist changes with `pushstore.OpenDir` (or another `CertificateStore`) if they must survive a restart; keep its directory on local storage, owned by the server's user
- [ ] On a GDS, check the host names and the subject of each request in `GDS.Requests` before `GDS.ApproveRequest` approves it; `Config.AutoApprove` approves only renewals of what was approved ([Approving GDS certificate requests](#approving-gds-certificate-requests))
- [ ] On a Local Discovery Server, keep secured registration (no `LDSAllowInsecureRegistration`) and configure `WithClientTrustList`
- [ ] Enable `WithMulticastDiscovery` only on interfaces where the server should be discoverable, and never trust a discovered URL without validating the server certificate
- [ ] Monitor certificate expiration dates
- [ ] Rotate certificates on a regular schedule
