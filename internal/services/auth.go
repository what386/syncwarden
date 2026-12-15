package services

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"syncwarden/internal/storage"
)

const sessionTimeout = 12 * time.Hour

type AuthResult int

const (
	AuthOK AuthResult = iota
	AuthUninitialized
	AuthRateLimited
	AuthUnauthorized
	AuthForbidden
	AuthStorageError
)

type Session struct {
	ID, CSRF string
	expires  time.Time
}

type Auth struct {
	path string

	mu          sync.Mutex
	admin       storage.AdminCredential
	sessions    map[string]Session
	nextAttempt time.Time
}

func OpenAuth(settingsFile string) (*Auth, error) {
	a := &Auth{path: storage.AdminPath(settingsFile), sessions: make(map[string]Session)}
	password, err := storage.LoadAdmin(a.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load web administrator: %w", err)
	}
	a.admin = password
	return a, nil
}

func (a *Auth) Initialized() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.admin.Configured()
}

var ErrInitialized = errors.New("administrator already set up")

func (a *Auth) Initialize(password string) (Session, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.admin.Configured() {
		return Session{}, ErrInitialized
	}
	admin, err := storage.CreateAdmin(a.path, password)
	if err != nil {
		// Another process may have initialized the account, or the parent flush
		// may have failed after publication. Never replace the published record.
		if saved, readErr := storage.LoadAdmin(a.path); readErr == nil {
			a.admin = saved
			if errors.Is(err, os.ErrExist) {
				return Session{}, ErrInitialized
			}
		}
		return Session{}, err
	}
	a.admin = admin
	return a.newSession(), nil
}

func (a *Auth) Login(username, password string) (Session, AuthResult) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.admin.Configured() {
		return Session{}, AuthUninitialized
	}
	if time.Now().Before(a.nextAttempt) {
		return Session{}, AuthRateLimited
	}
	if username != "admin" || !a.admin.Matches(password) {
		a.nextAttempt = time.Now().Add(time.Second)
		return Session{}, AuthUnauthorized
	}
	return a.newSession(), AuthOK
}

func (a *Auth) ReplacePassword(sessionID, current, password string) (Session, AuthResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !time.Now().Before(a.sessions[sessionID].expires) {
		return Session{}, AuthUnauthorized, nil
	}
	if time.Now().Before(a.nextAttempt) {
		return Session{}, AuthRateLimited, nil
	}
	if !a.admin.Matches(current) {
		a.nextAttempt = time.Now().Add(time.Second)
		return Session{}, AuthForbidden, nil
	}
	admin, err := storage.ReplaceAdmin(a.path, password)
	if !admin.Configured() {
		return Session{}, AuthStorageError, err
	}
	a.admin = admin
	clear(a.sessions)
	return a.newSession(), AuthOK, err
}

// newSession runs with the auth mutex held.
func (a *Auth) newSession() Session {
	now := time.Now()
	var oldest Session
	for id, s := range a.sessions {
		if !now.Before(s.expires) {
			delete(a.sessions, id)
		} else if oldest.ID == "" || s.expires.Before(oldest.expires) {
			oldest = s
		}
	}
	if len(a.sessions) >= 32 {
		delete(a.sessions, oldest.ID)
	}
	s := Session{ID: rand.Text(), CSRF: rand.Text(), expires: now.Add(sessionTimeout)}
	a.sessions[s.ID] = s
	return s
}

func (a *Auth) Session(id string) Session {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sessions[id]
	if !time.Now().Before(s.expires) {
		delete(a.sessions, id)
		return Session{}
	}
	return s
}

func (a *Auth) SignOut(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, id)
}
