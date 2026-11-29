// SPDX-License-Identifier: MIT

package ua

import "strings"

// additional enum values which are not generated.

const (
	NodeClassAll NodeClass = 0xff
)

// TypeID represents built-in type identifiers.
//
// All OPC UA DataEncodings are based on rules that are defined for a standard
// set of built-in types. These built-in types are then used to construct
// structures, arrays and messages.
//
// Specification: Part 6, 5.1.2.
type TypeID byte

const (
	TypeIDNull            TypeID = 0 // not part of specification but some servers (e.g. Prosys) return it anyway
	TypeIDBoolean         TypeID = 1
	TypeIDSByte           TypeID = 2
	TypeIDByte            TypeID = 3
	TypeIDInt16           TypeID = 4
	TypeIDUint16          TypeID = 5
	TypeIDInt32           TypeID = 6
	TypeIDUint32          TypeID = 7
	TypeIDInt64           TypeID = 8
	TypeIDUint64          TypeID = 9
	TypeIDFloat           TypeID = 10
	TypeIDDouble          TypeID = 11
	TypeIDString          TypeID = 12
	TypeIDDateTime        TypeID = 13
	TypeIDGUID            TypeID = 14
	TypeIDByteString      TypeID = 15
	TypeIDXMLElement      TypeID = 16
	TypeIDNodeID          TypeID = 17
	TypeIDExpandedNodeID  TypeID = 18
	TypeIDStatusCode      TypeID = 19
	TypeIDQualifiedName   TypeID = 20
	TypeIDLocalizedText   TypeID = 21
	TypeIDExtensionObject TypeID = 22
	TypeIDDataValue       TypeID = 23
	TypeIDVariant         TypeID = 24
	TypeIDDiagnosticInfo  TypeID = 25
)

// SecurityPolicyURI is a listing of UA security policy URIs
// Specification: Part 7, 6.6.161-166

const (
	SecurityPolicyURIPrefix              = "http://opcfoundation.org/UA/SecurityPolicy#"
	SecurityPolicyURINone                = "http://opcfoundation.org/UA/SecurityPolicy#None"
	SecurityPolicyURIBasic128Rsa15       = "http://opcfoundation.org/UA/SecurityPolicy#Basic128Rsa15"
	SecurityPolicyURIBasic256            = "http://opcfoundation.org/UA/SecurityPolicy#Basic256"
	SecurityPolicyURIBasic256Sha256      = "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
	SecurityPolicyURIAes128Sha256RsaOaep = "http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep"
	SecurityPolicyURIAes256Sha256RsaPss  = "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss"
	SecurityPolicyURIECCNistP256         = "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256"
	SecurityPolicyURIECCNistP384         = "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP384"

	// The ECC policies of OPC UA 1.05.07 with authenticated encryption.
	SecurityPolicyURIECCNistP256AesGcm     = "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256_AesGcm"
	SecurityPolicyURIECCNistP256ChaChaPoly = "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256_ChaChaPoly"
	SecurityPolicyURIECCCurve25519         = "http://opcfoundation.org/UA/SecurityPolicy#ECC_curve25519"

	// The ECC policies with Brainpool curves (RFC 5639) and Curve448.
	SecurityPolicyURIECCBrainpoolP256r1 = "http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP256r1"
	SecurityPolicyURIECCBrainpoolP384r1 = "http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP384r1"
	SecurityPolicyURIECCCurve448        = "http://opcfoundation.org/UA/SecurityPolicy#ECC_curve448"
)

var SecurityPolicyURIs = map[string]string{
	"None":                SecurityPolicyURINone,
	"Basic128Rsa15":       SecurityPolicyURIBasic128Rsa15,
	"Basic256":            SecurityPolicyURIBasic256,
	"Basic256Sha256":      SecurityPolicyURIBasic256Sha256,
	"Aes128Sha256RsaOaep": SecurityPolicyURIAes128Sha256RsaOaep,
	"Aes256Sha256RsaPss":  SecurityPolicyURIAes256Sha256RsaPss,
	"ECCNistP256":         SecurityPolicyURIECCNistP256,
	"ECCNistP384":         SecurityPolicyURIECCNistP384,

	"ECCNistP256AesGcm":     SecurityPolicyURIECCNistP256AesGcm,
	"ECCNistP256ChaChaPoly": SecurityPolicyURIECCNistP256ChaChaPoly,
	"ECCCurve25519":         SecurityPolicyURIECCCurve25519,

	"ECCBrainpoolP256r1": SecurityPolicyURIECCBrainpoolP256r1,
	"ECCBrainpoolP384r1": SecurityPolicyURIECCBrainpoolP384r1,
	"ECCCurve448":        SecurityPolicyURIECCCurve448,
}

// IsObsoleteSecurityPolicy reports whether the security policy with the given
// URI is obsolete: Basic128Rsa15 and Basic256, which rely on SHA-1. "Obsolete
// Security Policies shall not be enabled / usable without administrative
// intervention" (ConformanceUnit Security Policy Required of the UACore 1.05
// Profiles): a client uses them only when it is allowed to.
func IsObsoleteSecurityPolicy(policyURI string) bool {
	return policyURI == SecurityPolicyURIBasic128Rsa15 || policyURI == SecurityPolicyURIBasic256
}

// FormatSecurityPolicyURI converts a short name for a security policy into a
// canonical policy URI.
func FormatSecurityPolicyURI(policy string) string {
	if policy == "" {
		return ""
	}
	if p, ok := SecurityPolicyURIs[policy]; ok {
		return p
	}
	if !strings.HasPrefix(policy, SecurityPolicyURIPrefix) {
		return SecurityPolicyURIPrefix + policy
	}
	return policy
}
