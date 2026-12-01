// Package unlock guards every write behind the user's TOTP. A valid code opens a write session for
// one environment that lasts one hour from the unlock, never renewed by use. Sessions live in memory
// only: restarting the proxy locks everything.
package unlock

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/augusto/datasource-proxy/internal/store"
)

const (
	SessionLifetime = time.Hour

	secretKey     = "totp_secret"
	pendingKey    = "totp_pending"
	lastStepKey   = "totp_last_step"
	period        = 30
	maxFailures   = 5
	lockoutPeriod = 5 * time.Minute
)

var (
	ErrNotEnrolled = errors.New("2FA is not configured")
	ErrInvalidCode = errors.New("invalid or already used code")
	ErrLockedOut   = errors.New("too many wrong codes, try again in a few minutes")
)

type Session struct {
	ID          string    `json:"id"`
	Environment string    `json:"environment"`
	Started     time.Time `json:"started"`
	Expires     time.Time `json:"expires"`
}

type Manager struct {
	store *store.Store
	now   func() time.Time

	mu          sync.Mutex
	sessions    map[string]Session
	failures    int
	lockedUntil time.Time
}

func New(s *store.Store) *Manager {
	return &Manager{store: s, now: time.Now, sessions: map[string]Session{}}
}

// --- enrollment ---

func (m *Manager) Enrolled(ctx context.Context) bool {
	_, err := m.store.Setting(ctx, secretKey)
	return err == nil
}

// BeginEnrollment creates (or reuses) a pending secret and returns its key for the QR code. The secret
// only becomes active after ConfirmEnrollment with a code from it.
func (m *Manager) BeginEnrollment(ctx context.Context) (*otp.Key, error) {
	if pending, err := m.store.SealedSetting(ctx, pendingKey); err == nil {
		return otp.NewKeyFromURL(string(pending))
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "datasource-proxy", AccountName: "admin", Period: period})
	if err != nil {
		return nil, err
	}
	if err := m.store.SetSealedSetting(ctx, pendingKey, []byte(key.URL())); err != nil {
		return nil, err
	}
	return key, nil
}

func (m *Manager) ConfirmEnrollment(ctx context.Context, code string) error {
	pending, err := m.store.SealedSetting(ctx, pendingKey)
	if err != nil {
		return errors.New("start the 2FA setup first")
	}
	key, err := otp.NewKeyFromURL(string(pending))
	if err != nil {
		return err
	}
	if _, ok := matchStep(key.Secret(), code, m.now()); !ok {
		return ErrInvalidCode
	}
	if err := m.store.SetSealedSetting(ctx, secretKey, []byte(key.Secret())); err != nil {
		return err
	}
	return m.store.DeleteSetting(ctx, pendingKey)
}

// --- codes ---

// matchStep returns the time step whose code matches, allowing one step of clock skew either side.
func matchStep(secret, code string, now time.Time) (int64, bool) {
	if len(code) != 6 {
		return 0, false
	}
	current := now.Unix() / period
	for _, step := range []int64{current - 1, current, current + 1} {
		want, err := totp.GenerateCodeCustom(secret, time.Unix(step*period, 0), totp.ValidateOpts{Period: period, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		if err == nil && want == code {
			return step, true
		}
	}
	return 0, false
}

// Verify checks a code once: a code already used, or older than the last used one, is refused. Five
// wrong codes in a row lock every verification out for five minutes.
func (m *Manager) Verify(ctx context.Context, code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.now().Before(m.lockedUntil) {
		return ErrLockedOut
	}
	secret, err := m.store.SealedSetting(ctx, secretKey)
	if errors.Is(err, store.ErrNotFound) {
		return ErrNotEnrolled
	}
	if err != nil {
		return err
	}

	step, ok := matchStep(string(secret), code, m.now())
	if ok {
		if raw, err := m.store.Setting(ctx, lastStepKey); err == nil {
			if last, _ := strconv.ParseInt(string(raw), 10, 64); step <= last {
				ok = false
			}
		}
	}
	if !ok {
		m.failures++
		if m.failures >= maxFailures {
			m.failures = 0
			m.lockedUntil = m.now().Add(lockoutPeriod)
		}
		return ErrInvalidCode
	}
	m.failures = 0
	return m.store.SetSetting(ctx, lastStepKey, []byte(strconv.FormatInt(step, 10)))
}

// --- write sessions ---

func newID() string {
	b := make([]byte, 9)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Unlock verifies the code and opens a one hour write session for the environment, replacing any
// session it had.
func (m *Manager) Unlock(ctx context.Context, environment, code string) (Session, error) {
	if _, err := m.store.EnvironmentByName(ctx, environment); err != nil {
		return Session{}, errors.New("unknown environment")
	}
	if err := m.Verify(ctx, code); err != nil {
		return Session{}, err
	}
	now := m.now()
	s := Session{ID: newID(), Environment: environment, Started: now, Expires: now.Add(SessionLifetime)}
	m.mu.Lock()
	m.sessions[environment] = s
	m.mu.Unlock()
	return s, nil
}

func (m *Manager) Lock(environment string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, environment)
}

// Active returns the environment's write session if it has not expired.
func (m *Manager) Active(environment string) (Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[environment]
	if !ok {
		return Session{}, false
	}
	if !m.now().Before(s.Expires) {
		delete(m.sessions, environment)
		return Session{}, false
	}
	return s, true
}

func (m *Manager) Sessions() []Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Session, 0, len(m.sessions))
	for env, s := range m.sessions {
		if m.now().Before(s.Expires) {
			out = append(out, s)
		} else {
			delete(m.sessions, env)
		}
	}
	return out
}
