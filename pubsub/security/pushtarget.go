// SPDX-License-Identifier: MIT

package security

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// MinRequestedKeyCount is the smallest RequestedKeyCount of a PushTarget:
// "The minimum setting for this is three" (Part 14 §8.6.1).
const MinRequestedKeyCount = 3

const (
	// maxPushTargetString bounds the strings of a PushTarget and the names
	// of its folders.
	maxPushTargetString = 512
	// maxPushTargetProperties bounds the PushTargetProperties of a PushTarget,
	// encoded, which have no meaning here: with the limit of WithMaxPushTargets
	// they bound the memory of push targets.
	maxPushTargetProperties = 64 << 10
	// minPushInterval is the smallest RetryInterval, and the smallest time
	// between two scheduled pushes of a SecurityGroup to a target. The
	// specification gives no bound; without one a target that cannot be
	// reached would be dialled without a pause.
	minPushInterval = 100 * time.Millisecond
)

// PushTarget configures a PubSubKeyPushTarget of a KeyPusher: "all
// information required to establish a secure connection to the Server that
// is the target of a push operation" (PubSubKeyPushTargetType, Part 14
// §8.6.1; the arguments of AddPushTarget, §8.7.2). It does not change: "the
// PubSubKeyPushTarget must be removed and a new PubSubKeyPushTarget with
// updated connection information must be added" (§8.6.1).
type PushTarget struct {
	// ApplicationURI is the ApplicationUri of the target, and the name of
	// the PubSubKeyPushTarget (§8.7.2). It identifies the target.
	ApplicationURI string
	// EndpointURL is the URL of the Endpoint of the target: an opc.tcp,
	// opc.wss or opc.https URL.
	EndpointURL string
	// SecurityPolicyURI is the SecurityPolicy of the SecureChannel to the
	// target. "The MessageSecurityMode shall always be SignAndEncrypt"
	// (§8.6.1): the policy None is refused.
	SecurityPolicyURI string
	// UserTokenType has the type of the user token of the connection. Nil
	// is Anonymous: "authorization is accomplished in this case with the
	// application identity of the SKS" (§8.6.1).
	UserTokenType *ua.UserTokenPolicy
	// RequestedKeyCount is the number of keys of each push, at least
	// MinRequestedKeyCount.
	RequestedKeyCount uint16
	// RetryInterval is the interval at which a failed push is tried again,
	// at least 100 ms (a bound of this library).
	RetryInterval time.Duration
	// Folder is the path of the PubSubKeyPushTargetFolder names below
	// PublishSubscribe.KeyPushTargets the target is in; empty for
	// KeyPushTargets itself.
	Folder []string
	// Properties are the PushTargetProperties, "additional properties for the
	// push target" (§6.2.12.3), which have no meaning here. They are not
	// changed. Encoded they take at most 64 KiB (Bad_InvalidArgument).
	Properties []*ua.KeyValuePair
}

// PushTargetState is a PushTarget of a KeyPusher with its state.
type PushTargetState struct {
	PushTarget
	// SecurityGroups are the SecurityGroupIds connected to the target,
	// sorted.
	SecurityGroups []string
	// LastPushExecutionTime is "the time the last push operation was
	// executed successfully", LastPushErrorTime "the last time a push
	// operation failed" (§8.6.1). Zero: none has.
	LastPushExecutionTime time.Time
	LastPushErrorTime     time.Time
}

// PushTargetError is the error of KeyPusher.AddPushTarget for a PushTarget
// with invalid members. It wraps Bad_InvalidArgument.
type PushTargetError struct {
	// Arguments are the names of the invalid arguments of AddPushTarget
	// (Part 14 §8.7.2), in their order.
	Arguments []string
}

// Error implements error.
func (e *PushTargetError) Error() string {
	return "pubsub/security: invalid push target: " + strings.Join(e.Arguments, ", ")
}

// Unwrap returns Bad_InvalidArgument.
func (e *PushTargetError) Unwrap() error { return ua.StatusBadInvalidArgument }

// tokenType returns the type of the user token of the target.
func (t *PushTarget) tokenType() ua.UserTokenType {
	if t.UserTokenType == nil {
		return ua.UserTokenTypeAnonymous
	}
	return t.UserTokenType.TokenType
}

// check returns the *PushTargetError of the target; tokens are the types of
// user token the pusher has an identity for.
func (t *PushTarget) check(tokens []ua.UserTokenType) error {
	var bad []string
	check := func(ok bool, name string) {
		if !ok {
			bad = append(bad, name)
		}
	}
	check(validName(t.ApplicationURI), "ApplicationUri")
	check(validEndpointURL(t.EndpointURL), "EndpointUrl")
	check(t.SecurityPolicyURI != ua.SecurityPolicyURINone && uapolicy.IsSupported(t.SecurityPolicyURI), "SecurityPolicyUri")
	check(t.tokenType() == ua.UserTokenTypeAnonymous || slices.Contains(tokens, t.tokenType()), "UserTokenType")
	check(t.RequestedKeyCount >= MinRequestedKeyCount, "RequestedKeyCount")
	check(t.RetryInterval >= minPushInterval, "RetryInterval")
	if bad != nil {
		return &PushTargetError{Arguments: bad}
	}
	if err := checkProperties(t.Properties); err != nil {
		return err
	}
	var size uint64
	for _, p := range t.Properties {
		size += encodedLen(p)
	}
	if size > maxPushTargetProperties {
		return fmt.Errorf("pubsub/security: PushTargetProperties of %d bytes, more than %d: %w", size, maxPushTargetProperties, ua.StatusBadInvalidArgument)
	}
	return checkFolder(t.Folder)
}

// checkFolder refuses a folder path with an invalid name.
func checkFolder(path []string) error {
	for _, name := range path {
		if !validName(name) {
			return fmt.Errorf("pubsub/security: invalid push target folder name: %w", ua.StatusBadInvalidArgument)
		}
	}
	return nil
}

func validName(s string) bool {
	return s != "" && len(s) <= maxPushTargetString && utf8.ValidString(s)
}

func validEndpointURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || !validName(s) || u.Host == "" || u.User != nil {
		return false
	}
	switch u.Scheme {
	case "opc.tcp", "opc.wss", "opc.https":
		return true
	}
	return false
}

func (t *PushTarget) clone() PushTarget {
	c := *t
	c.Folder = slices.Clone(t.Folder)
	c.Properties = slices.Clone(t.Properties)
	if t.UserTokenType != nil {
		p := *t.UserTokenType
		c.UserTokenType = &p
	}
	return c
}
