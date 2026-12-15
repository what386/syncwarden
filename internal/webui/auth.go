package webui

import (
	"crypto/rand"
	"errors"
	"net/http"

	"syncwarden/internal/services"
)

const (
	sessionCookie = "syncwarden_session"
	formCookie    = "syncwarden_signin"
)

func (u *ui) session(r *http.Request) services.Session {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return services.Session{}
	}
	return u.auth.Session(cookie.Value)
}

func browserCookie(r *http.Request, name, value string, sameSite http.SameSite, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: name, Value: value, Path: "/", HttpOnly: true, SameSite: sameSite, MaxAge: maxAge,
		Secure: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
	}
}

func (u *ui) signIn(w http.ResponseWriter, r *http.Request, s services.Session, location string) {
	http.SetCookie(w, browserCookie(r, formCookie, "", http.SameSiteStrictMode, -1))
	http.SetCookie(w, browserCookie(r, sessionCookie, s.ID, http.SameSiteLaxMode, 0))
	http.Redirect(w, r, location, http.StatusSeeOther)
}

func (u *ui) signOut(w http.ResponseWriter, r *http.Request) {
	s := u.session(r)
	if !parseForm(w, r, s.CSRF) {
		return
	}
	u.auth.SignOut(s.ID)
	http.SetCookie(w, browserCookie(r, sessionCookie, "", http.SameSiteLaxMode, -1))
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func signinToken(r *http.Request) string {
	if cookie, err := r.Cookie(formCookie); err == nil {
		return cookie.Value
	}
	return ""
}

func (u *ui) authPage(w http.ResponseWriter, r *http.Request, page string, status int, message string) {
	token := signinToken(r)
	if token == "" {
		token = rand.Text()
		http.SetCookie(w, browserCookie(r, formCookie, token, http.SameSiteStrictMode, 600))
	}
	u.render(w, r, status, page, pageData{CSRF: token, Error: message})
}

func (u *ui) showSetup(w http.ResponseWriter, r *http.Request) {
	if u.auth.Initialized() {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	u.authPage(w, r, "setup", http.StatusOK, "")
}

func (u *ui) setup(w http.ResponseWriter, r *http.Request) {
	if u.auth.Initialized() {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !parseForm(w, r, signinToken(r)) {
		return
	}
	password := r.PostForm.Get("password")
	if password == "" {
		u.authPage(w, r, "setup", http.StatusBadRequest, "Enter a password.")
		return
	}
	if password != r.PostForm.Get("confirm_password") {
		u.authPage(w, r, "setup", http.StatusBadRequest, "The passwords do not match.")
		return
	}
	s, err := u.auth.Initialize(password)
	if errors.Is(err, services.ErrInitialized) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err != nil {
		u.log.Printf("Save web administrator: %v", err)
		u.authPage(w, r, "setup", http.StatusInternalServerError, "Could not save the admin account. Check the settings directory permissions.")
		return
	}
	u.signIn(w, r, s, "/")
}

func (u *ui) showLogin(w http.ResponseWriter, r *http.Request) {
	if !u.auth.Initialized() {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if u.session(r).ID != "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	u.authPage(w, r, "login", http.StatusOK, "")
}

func (u *ui) login(w http.ResponseWriter, r *http.Request) {
	if !parseForm(w, r, signinToken(r)) {
		return
	}
	s, result := u.auth.Login(r.PostForm.Get("username"), r.PostForm.Get("password"))
	switch result {
	case services.AuthOK:
		u.signIn(w, r, s, "/")
	case services.AuthUninitialized:
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
	case services.AuthRateLimited:
		w.Header().Set("Retry-After", "1")
		u.authPage(w, r, "login", http.StatusTooManyRequests, "Wait a moment and try again.")
	default:
		u.authPage(w, r, "login", http.StatusUnauthorized, "The username or password is incorrect.")
	}
}

func (u *ui) showPassword(w http.ResponseWriter, r *http.Request) {
	u.render(w, r, http.StatusOK, "password", pageData{PasswordChanged: r.URL.Query().Get("changed") == "1"})
}

func (u *ui) changePassword(w http.ResponseWriter, r *http.Request) {
	currentSession := u.session(r)
	if !parseForm(w, r, currentSession.CSRF) {
		return
	}
	current, password := r.PostForm.Get("current_password"), r.PostForm.Get("new_password")
	if current == "" || password == "" {
		u.render(w, r, http.StatusBadRequest, "password", pageData{Error: "Enter your current and new passwords."})
		return
	}
	if password != r.PostForm.Get("confirm_password") {
		u.render(w, r, http.StatusBadRequest, "password", pageData{Error: "The new passwords do not match."})
		return
	}
	next, result, err := u.auth.ReplacePassword(currentSession.ID, current, password)
	if err != nil {
		u.log.Printf("Save changed administrator password: %v", err)
	}
	switch result {
	case services.AuthOK:
		u.signIn(w, r, next, "/profile/password?changed=1")
	case services.AuthUnauthorized:
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	case services.AuthForbidden:
		u.render(w, r, http.StatusForbidden, "password", pageData{Error: "The current password is incorrect."})
	case services.AuthRateLimited:
		w.Header().Set("Retry-After", "1")
		u.render(w, r, http.StatusTooManyRequests, "password", pageData{Error: "Wait a moment and try again."})
	default:
		u.render(w, r, http.StatusInternalServerError, "password", pageData{Error: "Could not save the new password."})
	}
}
