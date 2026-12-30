package audit

import "time"

// The events the notify block can send. A queue row sends one when it opens
// and one each time it reopens, never per refused request, so a client
// retrying one refused version sends one event.
const (
	NoticeQueueOpen       = "queue_open"
	NoticeQueueReopen     = "queue_reopen"
	NoticeOverrideRequest = "override_request"
	NoticeOverrideApplied = "override_applied"
)

// NoticeEvents is every event the notify block's events list may name.
func NoticeEvents() []string {
	return []string{NoticeQueueOpen, NoticeQueueReopen, NoticeOverrideRequest, NoticeOverrideApplied}
}

// EventNotify is a notification that was not delivered: the queue was full,
// every attempt failed, or the process stopped first.
const EventNotify EventType = "notify"

// Notice is one event for the notify block, from a queue row or an override.
// QueueID is set on queue events, Override on override events. Unwaivable
// carries the queue row's reason no approval can release it.
type Notice struct {
	Event      string
	QueueID    int64
	Override   string
	PkgType    string
	PkgName    string
	PkgVersion string
	Check      string
	Detail     string
	Unwaivable string
	Identity   string
	ClientIP   string
	At         time.Time
}

// SetNotify registers send as where this handle's notices go. Set it before
// the handle is shared; it is read without a lock. send must not block.
func (a *DB) SetNotify(send func(Notice)) { a.notify = send }

// Notify hands n to the registered sender, if any.
func (a *DB) Notify(n Notice) {
	if a != nil && a.notify != nil {
		a.notify(n)
	}
}
