// SPDX-License-Identifier: MIT

package ua

import (
	"fmt"
	"sort"

	"github.com/otfabric/go-opcua/errors"
)

// SelectEndpoint returns the endpoint with the highest security level which matches
// security policy and security mode. policy and mode can be omitted so that
// only one of them has to match.
//
// Without a policy, an endpoint with an obsolete policy
// ([IsObsoleteSecurityPolicy]) is not selected, nor is one with a weaker mode
// in its place: the error then wraps errors.ErrNoMatchingEndpoint and
// errors.ErrObsoleteSecurityPolicy. With the name of the policy, the endpoint
// is returned; a client still needs to be allowed to use it.
func SelectEndpoint(endpoints []*EndpointDescription, policy string, mode MessageSecurityMode) (*EndpointDescription, error) {
	if len(endpoints) == 0 {
		return nil, errors.ErrNoEndpoints
	}

	sort.Sort(sort.Reverse(bySecurityLevel(endpoints)))
	policy = FormatSecurityPolicyURI(policy)

	var obsolete *EndpointDescription // skipped, with the strongest mode
	for _, p := range endpoints {
		if policy == "" {
			// highest security level, of the mode if there is one
			switch {
			case mode != MessageSecurityModeInvalid && p.SecurityMode != mode:
			case IsObsoleteSecurityPolicy(p.SecurityPolicyURI):
				if obsolete == nil || p.SecurityMode > obsolete.SecurityMode {
					obsolete = p
				}
			case obsolete != nil && p.SecurityMode < obsolete.SecurityMode:
			default:
				return p, nil
			}
			continue
		}

		// match only security policy
		if p.SecurityPolicyURI == policy && mode == MessageSecurityModeInvalid {
			return p, nil
		}

		// match both
		if p.SecurityPolicyURI == policy && p.SecurityMode == mode {
			return p, nil
		}
	}
	if obsolete != nil {
		return nil, fmt.Errorf("%w: %w: %s", errors.ErrNoMatchingEndpoint, errors.ErrObsoleteSecurityPolicy, obsolete.SecurityPolicyURI)
	}
	return nil, fmt.Errorf("%w: policy=%s mode=%s", errors.ErrNoMatchingEndpoint, policy, mode)
}

type bySecurityLevel []*EndpointDescription

func (a bySecurityLevel) Len() int           { return len(a) }
func (a bySecurityLevel) Swap(i, j int)      { a[i], a[j] = a[j], a[i] }
func (a bySecurityLevel) Less(i, j int) bool { return a[i].SecurityLevel < a[j].SecurityLevel }
