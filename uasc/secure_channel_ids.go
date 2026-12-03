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

// SecurityTokenID returns the TokenId of the SecurityToken that secures the
// messages the channel sends (Part 6 §6.7.6), 0 while the channel is not
// open. A renewal of the token changes it; with SecureChannelID it names a
// generation of the keys of the channel. It is not a secret.
func (s *SecureChannel) SecurityTokenID() uint32 {
	s.instancesMu.Lock()
	defer s.instancesMu.Unlock()
	if s.activeInstance == nil {
		return 0
	}
	return s.activeInstance.securityTokenID
}
