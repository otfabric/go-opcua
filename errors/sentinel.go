// SPDX-License-Identifier: MIT

package errors

import "errors"

// Connection errors.
var (
	ErrAlreadyConnected    = errors.New("opcua: already connected")
	ErrNotConnected        = errors.New("opcua: not connected")
	ErrSecureChannelClosed = errors.New("opcua: secure channel closed")
	ErrSessionClosed       = errors.New("opcua: session closed")
	ErrSessionNotActivated = errors.New("opcua: session not activated")
	ErrReconnectAborted    = errors.New("opcua: reconnect aborted")
)

// Configuration errors.
var (
	ErrInvalidEndpoint    = errors.New("opcua: invalid endpoint")
	ErrNoCertificate      = errors.New("opcua: no certificate")
	ErrInvalidPrivateKey  = errors.New("opcua: invalid private key")
	ErrInvalidCertificate = errors.New("opcua: invalid certificate")
	ErrNoMatchingEndpoint = errors.New("opcua: no matching endpoint")
	ErrNoEndpoints        = errors.New("opcua: no endpoints available")
	// ErrObsoleteSecurityPolicy is returned for an obsolete security policy
	// (ua.IsObsoleteSecurityPolicy) that is not allowed explicitly.
	ErrObsoleteSecurityPolicy = errors.New("opcua: obsolete security policy not allowed (AllowObsoleteSecurityPolicies)")

	// ErrInsecureNotAllowed is returned for a client configured without
	// message security and without the InsecureNoSecurity option.
	ErrInsecureNotAllowed = errors.New("opcua: connection without message security needs the InsecureNoSecurity option")
)

// Subscription errors.
var (
	ErrSubscriptionNotFound  = errors.New("opcua: subscription not found")
	ErrMonitoredItemNotFound = errors.New("opcua: monitored item not found")
	ErrInvalidSubscriptionID = errors.New("opcua: invalid subscription ID")
	ErrSlowConsumer          = errors.New("opcua: slow consumer: messages may be dropped")
)

// Namespace errors.
var (
	ErrNamespaceNotFound    = errors.New("opcua: namespace not found")
	ErrInvalidNamespaceType = errors.New("opcua: invalid namespace array type")
)

// Codec errors.
var (
	ErrUnsupportedType = errors.New("opcua: unsupported type")
	ErrArrayTooLarge   = errors.New("opcua: array too large")
	ErrUnbalancedArray = errors.New("opcua: unbalanced multi-dimensional array")
)

// Response errors.
var (
	ErrInvalidResponseType = errors.New("opcua: invalid response type")
	ErrEmptyResponse       = errors.New("opcua: empty response")
)

// Outcome errors.
var (
	// ErrOutcomeUnknown reports that a request which changes something at the
	// server (Write, Call, HistoryUpdate, AddNodes and the like) failed after
	// it was sent, without an answer that tells whether the server carried it
	// out: the connection was lost, the request timed out, or its context
	// ended. All of it, a part of it or nothing may have been carried out. The
	// error wraps the one that ended the request, which errors.Is and errors.As
	// find as well. Without it such a request was not carried out,
	// or the server answered it.
	ErrOutcomeUnknown = errors.New("opcua: outcome unknown, the server may have carried out the request")
)

// Security errors.
var (
	ErrUnsupportedSecurityPolicy = errors.New("opcua: unsupported security policy")
	ErrInvalidSecurityConfig     = errors.New("opcua: invalid security configuration")
	ErrSignatureValidationFailed = errors.New("opcua: signature validation failed")
	ErrInvalidCiphertext         = errors.New("opcua: invalid ciphertext")
	ErrInvalidPlaintext          = errors.New("opcua: invalid plaintext")
)

// Protocol errors.
var (
	ErrInvalidMessageType = errors.New("opcua: invalid message type")
	ErrMessageTooLarge    = errors.New("opcua: message too large")
	ErrMessageTooSmall    = errors.New("opcua: message too small")
	ErrTooManyChunks      = errors.New("opcua: too many chunks")
	ErrInvalidState       = errors.New("opcua: invalid state")
	ErrDuplicateHandler   = errors.New("opcua: duplicate handler registration")
	ErrUnknownService     = errors.New("opcua: unknown service")

	// ErrReverseHelloRejected reports that a ReverseHello message was
	// refused: its ServerUri or EndpointUrl is not what the client expects,
	// or does not match the server certificate the client is configured with.
	ErrReverseHelloRejected = errors.New("opcua: reverse hello rejected")
)

// Callback errors: what the library reports when a function of the
// application that it calls does not return.
var (
	// ErrCallbackPanicked reports that a function of the application
	// panicked. The library recovered the panic; a decision of that function
	// counts as a refusal.
	ErrCallbackPanicked = errors.New("opcua: callback panicked")

	// ErrCallbackExited reports that a function of the application ended the
	// goroutine it was called on (runtime.Goexit) instead of returning. A
	// decision of that function counts as a refusal, and what the goroutine
	// held is released.
	ErrCallbackExited = errors.New("opcua: callback ended its goroutine")
)

// Node ID errors.
var (
	ErrInvalidNodeID         = errors.New("opcua: invalid node ID")
	ErrInvalidNamespace      = errors.New("opcua: invalid namespace")
	ErrTypeAlreadyRegistered = errors.New("opcua: type already registered")
)
