package tsapi

import (
	"io"
	"net/http"
	"strconv"
	"time"
)

// retryWait is the wait before the second attempt of a read. The wait
// doubles for each attempt after that.
var retryWait = time.Second

const (
	// readAttempts is how often a read is sent at most.
	readAttempts = 3
	// longestRetryAfter is the longest wait the server may ask for. A
	// longer one would not fit into the timeout of the request.
	longestRetryAfter = 20 * time.Second
)

// retryReads sends a GET again when the server answers that it is busy or
// briefly unavailable. Only GET is sent again: a write that was answered that
// way may have been applied, and the token requests are POSTs. The waits end
// with the request's context, so they count against its timeout.
type retryReads struct {
	next http.RoundTripper
}

func (t retryReads) RoundTrip(req *http.Request) (*http.Response, error) {
	wait := retryWait
	for attempt := 1; ; attempt++ {
		res, err := t.next.RoundTrip(req)
		if err != nil || req.Method != http.MethodGet || attempt == readAttempts || !temporary(res.StatusCode) {
			return res, err
		}
		if s := res.Header.Get("Retry-After"); s != "" {
			seconds, err := strconv.Atoi(s)
			if err != nil || seconds < 0 || time.Duration(seconds)*time.Second > longestRetryAfter {
				return res, nil
			}
			wait = time.Duration(seconds) * time.Second
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-req.Context().Done():
			// The answer of the server says more than the context's error.
			timer.Stop()
			return res, nil
		}
		// The connection is reused only if the body was read to its end.
		io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
		res.Body.Close()
		wait *= 2
	}
}

func temporary(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}
