// SPDX-License-Identifier: MIT

package opcua

// SubscriptionRecoveryOutcome describes what happened to a subscription during
// automatic reconnect recovery.
type SubscriptionRecoveryOutcome string

const (
	// SubscriptionRecoveryTransferred means that the client has the subscription
	// that it had, and that no notification was missing. The subscription was
	// transferred to the new session or, when SessionReactivated of the event is
	// set, was still in the session of the client.
	SubscriptionRecoveryTransferred SubscriptionRecoveryOutcome = "transferred"

	// SubscriptionRecoveryRepublished means some or all buffered notifications
	// were recovered via Republish, after a successful TransferSubscriptions or,
	// when SessionReactivated of the event is set, without one.
	SubscriptionRecoveryRepublished SubscriptionRecoveryOutcome = "republished"

	// SubscriptionRecoveryRecreated means the subscription could not be
	// transferred and was recreated as a new subscription on the server.
	SubscriptionRecoveryRecreated SubscriptionRecoveryOutcome = "recreated"

	// SubscriptionRecoveryPartial means recovery was only partially successful:
	// some sequence numbers were republished but a gap remains, or the
	// subscription was recreated but the server did not create all of its
	// triggering links again (Detail names them; the next recreation tries
	// them again).
	SubscriptionRecoveryPartial SubscriptionRecoveryOutcome = "partially_recovered"

	// SubscriptionRecoveryUnrecoverableGap means the client's expected next
	// sequence number is not present in the server's retransmission buffer;
	// notifications between the last delivered message and the oldest buffered
	// message are permanently lost.
	SubscriptionRecoveryUnrecoverableGap SubscriptionRecoveryOutcome = "unrecoverable_gap"
)

// SubscriptionRecoveryEvent is delivered to the handler registered via
// [WithSubscriptionRecoveryHandler] after each subscription recovery attempt
// during automatic reconnect.
type SubscriptionRecoveryEvent struct {
	// SubscriptionID is the OPC UA subscription identifier on the server.
	SubscriptionID uint32

	// Outcome describes the recovery result for this subscription.
	Outcome SubscriptionRecoveryOutcome

	// SessionReactivated is set when the session of the client survived the loss
	// of the connection and was activated again, with the subscription in it:
	// the subscription was not transferred. It is not set when the subscription
	// was transferred to a new session (TransferSubscriptions, OPC 10000-4
	// §5.14.7) or recreated.
	SessionReactivated bool

	// AvailableSequenceNumbers contains the sequence numbers that the server
	// reported as available for retransmission at the time of recovery.
	// It is empty when the subscription was recreated, transfer failed or the
	// session was reactivated: only TransferSubscriptions reports them.
	AvailableSequenceNumbers []uint32

	// Detail is a human-readable description of the outcome, suitable for
	// logging or display. It is never empty.
	Detail string
}
