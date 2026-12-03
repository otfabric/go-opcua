// SPDX-License-Identifier: MIT

package secobs

// PubSubHasObserver reports whether rt, a *pubsub.PubSub, has a
// SecurityObserver. Package pubsub sets it in its init, and nothing assigns
// it after that. It exists for pubsub/sks, which reports the GetSecurityKeys
// calls of a Puller to the runtime: sks imports pubsub, so pubsub cannot ask
// sks, and a method of pubsub that tells would be new API.
var PubSubHasObserver func(rt any) bool

// PubSubObserved reports whether rt has a SecurityObserver. It reports true
// when PubSubHasObserver is not set (package pubsub is not linked), so that
// what is reported stays as it was.
func PubSubObserved(rt any) bool {
	if PubSubHasObserver == nil {
		return true
	}
	return PubSubHasObserver(rt)
}
