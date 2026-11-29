// SPDX-License-Identifier: MIT

package security

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/otfabric/go-opcua/ua"
)

var nullNodeID = ua.NewNumericNodeID(0, 0)

// checkPermissions refuses RolePermissions without a role.
func checkPermissions(perms []*ua.RolePermissionType) error {
	for i, p := range perms {
		if p == nil || p.RoleID == nil || p.RoleID.Equal(nullNodeID) {
			return fmt.Errorf("pubsub/security: RolePermissions %d without RoleId: %w", i, ua.StatusBadInvalidArgument)
		}
	}
	return nil
}

// checkProperties refuses properties without a key and values that cannot be
// encoded.
func checkProperties(props []*ua.KeyValuePair) error {
	for i, p := range props {
		if p == nil || p.Key == nil || p.Key.Name == "" {
			return fmt.Errorf("pubsub/security: property %d without key: %w", i, ua.StatusBadInvalidArgument)
		}
		if _, err := ua.Encode(p); err != nil {
			return fmt.Errorf("pubsub/security: property %q: %w: %w", p.Key.Name, ua.StatusBadInvalidArgument, err)
		}
	}
	return nil
}

// sameElements reports whether a and b, which encode, have the same elements.
func sameElements[T any](a, b []*T) bool {
	return slices.EqualFunc(a, b, func(x, y *T) bool {
		ex, _ := ua.Encode(x)
		ey, _ := ua.Encode(y)
		return bytes.Equal(ex, ey)
	})
}

// mayCall reports whether the RolePermissions of a SecurityGroup give c the
// Call Permission. A group without RolePermissions restricts nobody.
func mayCall(perms []*ua.RolePermissionType, c *Caller) bool {
	return len(perms) == 0 || slices.ContainsFunc(perms, func(p *ua.RolePermissionType) bool {
		return p.Permissions&ua.PermissionTypeCall != 0 && c.HasRole(p.RoleID)
	})
}
