// Package browser opens a page of the admin UI in the user's browser.
package browser

import (
	"os/exec"
	"runtime"
	"sync"
	"time"
)

// Opener opens URLs, at most once per key within the interval, so a model retrying a write does not
// open a tab per attempt.
type Opener struct {
	interval time.Duration
	open     func(url string) error

	mu   sync.Mutex
	last map[string]time.Time
}

func NewOpener(interval time.Duration) *Opener {
	return &Opener{interval: interval, open: openURL, last: map[string]time.Time{}}
}

// Open reports whether it asked the browser to open the URL; false means it did shortly before, or
// the system has no way to open one.
func (o *Opener) Open(key, url string) bool {
	o.mu.Lock()
	if t, ok := o.last[key]; ok && time.Since(t) < o.interval {
		o.mu.Unlock()
		return false
	}
	o.last[key] = time.Now()
	o.mu.Unlock()
	return o.open(url) == nil
}

func openURL(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "linux", "freebsd", "openbsd":
		cmd = exec.Command("xdg-open", url)
	default:
		return exec.ErrNotFound
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
