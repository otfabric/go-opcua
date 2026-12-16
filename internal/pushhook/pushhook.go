// SPDX-License-Identifier: MIT

// Package pushhook lets the server follow the changes of a
// pubsub/security.KeyPusher synchronously, as native processing of the
// library, while the OnChange functions of the application are delivered on
// a lane (callback isolation §4.3).
package pushhook

// OnChange registers fn, called on the goroutine that made the change, with
// no lock of the KeyPusher, after a push target or folder of pusher changed.
// It returns the function that unregisters it. pubsub/security sets it.
var OnChange func(pusher any, fn func(applicationURI string)) (cancel func())
