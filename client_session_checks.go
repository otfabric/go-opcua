// SPDX-License-Identifier: MIT

package opcua

import (
	"fmt"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

// checkServerNonce checks the ServerNonce of a CreateSession or ActivateSession
// response: "This number shall have a length between 32 and 128 bytes inclusive.
// The Client shall check the length" (Part 4 §5.7.2.2, §5.7.3.2).
//
// On a channel without security it is checked when it protects a user token
// (checkTokenNonce): nothing else is signed with it, and known servers send a
// null one there (docs/interop-gaps.md).
func checkServerNonce(sc *uasc.SecureChannel, nonce []byte) error {
	if sc.SecurityMode() == ua.MessageSecurityModeNone {
		return nil
	}
	return checkNonceLength(nonce)
}

// checkTokenNonce checks the ServerNonce that protects the user token of cfg.
func checkTokenNonce(sc *uasc.SecureChannel, cfg *uasc.SessionConfig, nonce []byte) error {
	policy := cfg.AuthPolicyURI
	if policy == "" {
		policy = sc.SecurityPolicyURI()
	}
	if _, ok := cfg.UserIdentityToken.(*ua.AnonymousIdentityToken); ok || policy == ua.SecurityPolicyURINone {
		return nil
	}
	return checkNonceLength(nonce)
}

func checkNonceLength(nonce []byte) error {
	if n := len(nonce); n < 32 || n > 128 {
		return fmt.Errorf("opcua: a ServerNonce of %d bytes, not 32 to 128: %w", n, ua.StatusBadNonceInvalid)
	}
	return nil
}

// checkTokenPolicy refuses a secret under an ECC policy on a channel without
// security: "If the SecurityMode is None, SecurityPolicies based on ECC or
// RSA_DH are not allowed and Clients shall not use UserTokenPolicies that
// require encryption with these SecurityPolicies" (Part 4 §7.41).
func checkTokenPolicy(sc *uasc.SecureChannel, cfg *uasc.SessionConfig) error {
	if policy := ecdhPolicyFor(sc, cfg); policy != "" && sc.SecurityMode() == ua.MessageSecurityModeNone {
		return fmt.Errorf("%w: the user token policy is %s on a channel with mode None (OPC 10000-4 §7.41)", errors.ErrInvalidSecurityConfig, policy)
	}
	return nil
}

// secretOverNone reports whether a UserTokenPolicy of the type kind with the
// security policy policy is one that checkTokenPolicy refuses on ep.
func secretOverNone(ep *ua.EndpointDescription, kind ua.UserTokenType, policy string) bool {
	return ep.SecurityMode == ua.MessageSecurityModeNone && uapolicy.IsECC(policy) &&
		(kind == ua.UserTokenTypeUserName || kind == ua.UserTokenTypeIssuedToken)
}
