// SPDX-License-Identifier: MIT

package opcua

// TestingDeliveryDone returns a channel that is closed when the goroutine of
// the delivery queue of s has ended, nil for a subscription without one.
func (s *Subscription) TestingDeliveryDone() <-chan struct{} {
	if s.delivery == nil {
		return nil
	}
	return s.delivery.done
}
