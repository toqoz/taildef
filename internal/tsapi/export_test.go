package tsapi

import "time"

// SetRetryWait changes the wait before a read is sent again and returns a
// function that restores it.
func SetRetryWait(d time.Duration) (restore func()) {
	old := retryWait
	retryWait = d
	return func() { retryWait = old }
}
