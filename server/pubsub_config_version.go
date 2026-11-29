// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// The ConfigurationVersion of the PubSub configuration is "the time of the last
// configuration change" (OPC 10000-14 §9.1.3.2) as a VersionTime, "the time in
// seconds since the year 2000" (OPC 10000-4 §7.43). "The ConfigurationVersion is
// updated to the current time after successful execution of CloseAndUpdate" (Part
// 14 §9.1.3.7.6), and here after each change in the PubSub transaction. A change
// made on the runtime directly (Server.PubSub) and the Methods of the Security
// Key Service do not update it.

// ErrPubSubVersionExhausted reports a change of the PubSub configuration whose
// ConfigurationVersion is the last one of the UInt32 VersionTime: there is no
// greater one (Part 4 §7.43). It comes with ua.StatusBadConfigurationError, and
// the change is not made.
var ErrPubSubVersionExhausted = errors.New("server: no ConfigurationVersion of the PubSub configuration is left")

// nextPubSubVersion returns the ConfigurationVersion of a configuration that
// changes now: "the new value shall be greater than the previous value" (Part 4
// §7.43), also for two changes in a second or with a clock that was set back. The
// caller holds the PubSub transaction.
func (s *Server) nextPubSubVersion() (uint32, error) {
	last := s.ps.version.Load()
	if last == math.MaxUint32 {
		return 0, fmt.Errorf("%w: %w", ErrPubSubVersionExhausted, ua.StatusBadConfigurationError)
	}
	return max(versionTime(time.Now()), last+1), nil
}

// setPubSubVersion makes v the ConfigurationVersion and notifies the monitored
// items of its Property.
func (s *Server) setPubSubVersion(v uint32) {
	s.ps.version.Store(v)
	s.ps.mu.Lock()
	m := s.ps.model
	s.ps.mu.Unlock()
	if m != nil && m.file != nil {
		go m.file.changed()
	}
}

// versionTime is t as a VersionTime, which is never 0.
func versionTime(t time.Time) uint32 {
	s := t.Unix() - time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	return uint32(min(max(s, 1), math.MaxUint32))
}
