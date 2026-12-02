package browser

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestOpener_OncePerKeyWithinTheInterval(t *testing.T) {
	var opened []string
	o := &Opener{interval: time.Minute, open: func(url string) error { opened = append(opened, url); return nil }, last: map[string]time.Time{}}
	assert.True(t, o.Open("staging", "http://x/unlock?env=staging"))
	assert.False(t, o.Open("staging", "http://x/unlock?env=staging"), "a retry does not open another tab")
	assert.True(t, o.Open("prod", "http://x/unlock?env=prod"))
	assert.Len(t, opened, 2)

	o.last["staging"] = time.Now().Add(-2 * time.Minute)
	assert.True(t, o.Open("staging", "http://x/unlock?env=staging"))
}
