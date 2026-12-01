package unlock

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/augusto/datasource-proxy/internal/store"
	"github.com/augusto/datasource-proxy/internal/vault"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func code(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	c, err := totp.GenerateCodeCustom(secret, at, totp.ValidateOpts{Period: period, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	require.NoError(t, err)
	return c
}

// newEnrolled returns a manager with 2FA configured, its secret, a clock and an environment "prod".
func newEnrolled(t *testing.T) (*Manager, string, *clock) {
	t.Helper()
	ctx := context.Background()
	v, _ := vault.New(bytes.Repeat([]byte{1}, 32))
	st, err := store.Open(filepath.Join(t.TempDir(), "dsp.db"), v)
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	_, err = st.SaveEnvironment(ctx, store.Environment{Name: "prod"})
	require.NoError(t, err)

	clk := &clock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	m := New(st)
	m.now = clk.now

	assert.False(t, m.Enrolled(ctx))
	key, err := m.BeginEnrollment(ctx)
	require.NoError(t, err)
	again, err := m.BeginEnrollment(ctx)
	require.NoError(t, err)
	assert.Equal(t, key.Secret(), again.Secret(), "reopening the setup shows the same QR code")

	assert.ErrorIs(t, m.ConfirmEnrollment(ctx, "000000"), ErrInvalidCode)
	require.NoError(t, m.ConfirmEnrollment(ctx, code(t, key.Secret(), clk.t)))
	assert.True(t, m.Enrolled(ctx))

	clk.t = clk.t.Add(time.Minute)
	return m, key.Secret(), clk
}

func TestUnlock_WithoutEnrollmentNothingUnlocks(t *testing.T) {
	v, _ := vault.New(bytes.Repeat([]byte{1}, 32))
	st, err := store.Open(filepath.Join(t.TempDir(), "dsp.db"), v)
	require.NoError(t, err)
	defer st.Close()
	_, _ = st.SaveEnvironment(context.Background(), store.Environment{Name: "prod"})

	_, err = New(st).Unlock(context.Background(), "prod", "123456")
	assert.ErrorIs(t, err, ErrNotEnrolled)
}

func TestUnlock_OpensOneEnvironmentForOneHour(t *testing.T) {
	ctx := context.Background()
	m, secret, clk := newEnrolled(t)

	s, err := m.Unlock(ctx, "prod", code(t, secret, clk.t))
	require.NoError(t, err)
	assert.Equal(t, clk.t.Add(time.Hour), s.Expires)

	_, ok := m.Active("prod")
	assert.True(t, ok)
	_, ok = m.Active("staging")
	assert.False(t, ok, "unlocking prod does not unlock another environment")

	clk.t = clk.t.Add(59 * time.Minute)
	_, ok = m.Active("prod")
	assert.True(t, ok)
	clk.t = clk.t.Add(time.Minute)
	_, ok = m.Active("prod")
	assert.False(t, ok, "the session ends one hour after the unlock, whatever the use")
}

func TestUnlock_ACodeWorksOnce(t *testing.T) {
	ctx := context.Background()
	m, secret, clk := newEnrolled(t)
	c := code(t, secret, clk.t)

	_, err := m.Unlock(ctx, "prod", c)
	require.NoError(t, err)
	m.Lock("prod")

	_, err = m.Unlock(ctx, "prod", c)
	assert.ErrorIs(t, err, ErrInvalidCode)
	_, err = m.Unlock(ctx, "prod", code(t, secret, clk.t.Add(-30*time.Second)))
	assert.ErrorIs(t, err, ErrInvalidCode, "an older code than the last used one is refused")

	clk.t = clk.t.Add(30 * time.Second)
	_, err = m.Unlock(ctx, "prod", code(t, secret, clk.t))
	assert.NoError(t, err, "the next code works")
}

func TestUnlock_FiveWrongCodesLockOut(t *testing.T) {
	ctx := context.Background()
	m, secret, clk := newEnrolled(t)

	for range maxFailures {
		_, err := m.Unlock(ctx, "prod", "000000")
		assert.ErrorIs(t, err, ErrInvalidCode)
	}
	_, err := m.Unlock(ctx, "prod", code(t, secret, clk.t))
	assert.ErrorIs(t, err, ErrLockedOut, "even the right code waits out the lockout")

	clk.t = clk.t.Add(lockoutPeriod)
	_, err = m.Unlock(ctx, "prod", code(t, secret, clk.t))
	assert.NoError(t, err)
}

func TestUnlock_UnknownEnvironment(t *testing.T) {
	m, secret, clk := newEnrolled(t)
	_, err := m.Unlock(context.Background(), "nope", code(t, secret, clk.t))
	assert.Error(t, err)
}
