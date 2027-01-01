// SPDX-License-Identifier: MIT

package uasc

// SecureChannelID returns the SecureChannelId the server assigned to the
// channel (Part 6 §6.7.6), 0 while the channel is not open. It is unique
// among the open channels of that server and may be used again for another
// channel after this one ended. It is not a secret: it travels in the clear
// in every message of the channel.
func (s *SecureChannel) SecureChannelID() uint32 {
	s.instancesMu.Lock()
	defer s.instancesMu.Unlock()
	if s.activeInstance == nil {
		return 0
	}
	return s.activeInstance.secureChannelID
}

// SecurityTokenID returns the TokenId of the last SecurityToken of the channel
// (Part 6 §6.7.6), 0 while the channel is not open. A renewal of the token
// changes it, on a server before it sends with the new one (Part 4 §5.6.2.1);
// with SecureChannelID it names a generation of the keys of the channel. It is
// not a secret.
func (s *SecureChannel) SecurityTokenID() uint32 {
	s.instancesMu.Lock()
	defer s.instancesMu.Unlock()
	if newest := s.newestNeedsLock(); newest != nil {
		return newest.securityTokenID
	}
	return 0
}
