package webui

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"syncwarden/internal/services"
	"syncwarden/internal/storage"
	"testing"
)

func responseCookie(t *testing.T, response *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("response %d did not set %s", response.Code, name)
	return nil
}

func TestFirstRunAdminSetupAndSignIn(t *testing.T) {
	const password = "x"
	const origin = "http://syncwarden.local"
	u := emptyTestUI(t)
	handler := u.handler()
	other, err := services.OpenAuth(u.file)
	if err != nil {
		t.Fatal(err)
	}

	res := request(handler, "GET", "/", nil, nil, "")
	if res.Code != http.StatusSeeOther || res.Header().Get("Location") != "/setup" {
		t.Fatalf("first request: %d %s", res.Code, res.Header().Get("Location"))
	}
	if got := request(handler, "POST", "/operations", url.Values{"action": {"sync"}}, nil, "").Code; got != http.StatusUnauthorized {
		t.Fatalf("unauthenticated operation: %d", got)
	}
	res = request(handler, "GET", "/setup", nil, nil, "")
	if policy := res.Header().Get("Referrer-Policy"); policy != "same-origin" {
		t.Fatalf("setup form requires a policy that preserves its same-origin Origin header, got %q", policy)
	}
	form := responseCookie(t, res, formCookie)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "Create admin account") ||
		!strings.Contains(res.Body.String(), "/assets/setup/setup.css") ||
		!strings.Contains(res.Body.String(), form.Value) || strings.Contains(res.Body.String(), "minlength") {
		t.Fatalf("setup page: %d %s", res.Code, res.Body)
	}

	values := url.Values{"csrf": {form.Value}, "password": {""}, "confirm_password": {""}}
	if got := request(handler, "POST", "/setup", values, form, "").Code; got != http.StatusBadRequest {
		t.Fatalf("empty password: %d", got)
	}
	values.Set("password", password)
	values.Set("confirm_password", "does-not-match")
	if got := request(handler, "POST", "/setup", values, form, "").Code; got != http.StatusBadRequest {
		t.Fatalf("mismatched confirmation: %d", got)
	}
	values.Set("confirm_password", password)
	if got := request(handler, "POST", "/setup", values, nil, "").Code; got != http.StatusForbidden {
		t.Fatalf("setup without form cookie: %d", got)
	}
	if got := request(handler, "POST", "/setup", values, form, "http://outside.invalid").Code; got != http.StatusForbidden {
		t.Fatalf("cross-origin setup: %d", got)
	}
	if _, err := os.Stat(storage.AdminPath(u.file)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed setup should not create a file: %v", err)
	}
	res = request(handler, "POST", "/setup", values, form, origin)
	if res.Code != http.StatusSeeOther || res.Header().Get("Location") != "/" {
		t.Fatalf("create admin: %d %s", res.Code, res.Body)
	}
	cookie := responseCookie(t, res, sessionCookie)
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("session cookie missing expected flags: %v", cookie)
	}
	res = request(handler, "GET", "/", nil, cookie, "")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "Connect your vaults") {
		t.Fatalf("first-run login: %d %s", res.Code, res.Body)
	}
	data, err := os.ReadFile(storage.AdminPath(u.file))
	if err != nil || strings.Contains(string(data), `"`+password+`"`) {
		t.Fatalf("administrator credential file was unreadable or stored the plaintext password: %v", err)
	}
	info, err := os.Stat(storage.AdminPath(u.file))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("administrator credential file must have mode 0600: %v", err)
	}
	if _, err := other.Initialize("another-admin-password"); !errors.Is(err, services.ErrInitialized) {
		t.Fatalf("second instance did not respect initial setup: %v", err)
	}

	reopened, err := services.OpenAuth(u.file)
	if err != nil {
		t.Fatal(err)
	}
	restarted := &ui{service: u.service, auth: reopened, log: u.log}
	handler = restarted.handler()
	res = request(handler, "GET", "/", nil, cookie, "")
	if res.Code != http.StatusSeeOther || res.Header().Get("Location") != "/login" {
		t.Fatalf("restarting should retain credentials and expire sessions: %d %s", res.Code, res.Header().Get("Location"))
	}
	res = request(handler, "GET", "/login", nil, nil, "")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "/assets/login/login.css") {
		t.Fatalf("sign-in page: %d %s", res.Code, res.Body)
	}
	form = responseCookie(t, res, formCookie)
	values = url.Values{"csrf": {form.Value}, "username": {"admin"}, "password": {password}}
	res = request(handler, "POST", "/login", values, form, origin)
	if res.Code != http.StatusSeeOther || res.Header().Get("Location") != "/" {
		t.Fatalf("sign in after restart: %d %s", res.Code, res.Body)
	}
	cookie = responseCookie(t, res, sessionCookie)
	if got := request(handler, "POST", "/logout", url.Values{"csrf": {form.Value}}, cookie, "").Code; got != http.StatusForbidden {
		t.Fatalf("sign-in token accepted as session token: %d", got)
	}
	logout := url.Values{"csrf": {reopened.Session(cookie.Value).CSRF}}
	if got := request(handler, "POST", "/logout", logout, cookie, "").Code; got != http.StatusSeeOther {
		t.Fatalf("sign out: %d", got)
	}
	if got := request(handler, "GET", "/dashboard", nil, cookie, "").Code; got != http.StatusUnauthorized {
		t.Fatalf("revoked session still grants access: %d", got)
	}
	res = request(handler, "GET", "/login", nil, nil, "")
	form = responseCookie(t, res, formCookie)
	values.Set("csrf", form.Value)
	values.Set("password", "incorrect-password")
	res = request(handler, "POST", "/login", values, form, "")
	if res.Code != http.StatusUnauthorized || !strings.Contains(res.Body.String(), "incorrect") {
		t.Fatalf("incorrect password: %d %s", res.Code, res.Body)
	}
}

func TestChangePasswordReplacesCredentialAndSessions(t *testing.T) {
	u := testUI(t)
	handler := u.handler()
	const updated = "z"

	res := request(handler, "GET", "/profile/password", nil, u.cookie(), "")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `<a href="/profile/password" aria-current="page">Change password</a>`) ||
		!strings.Contains(res.Body.String(), `name="current_password"`) {
		t.Fatalf("password page: %d %s", res.Code, res.Body)
	}
	form := url.Values{
		"csrf": {u.adminSession.CSRF}, "current_password": {testAdmin},
		"new_password": {updated}, "confirm_password": {"mismatch"},
	}
	res = request(handler, "POST", "/profile/password", form, u.cookie(), "")
	if res.Code != http.StatusBadRequest || !strings.Contains(res.Body.String(), "do not match") {
		t.Fatalf("password confirmation: %d %s", res.Code, res.Body)
	}
	form.Set("confirm_password", updated)
	res = request(handler, "POST", "/profile/password", form, nil, "")
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated password change returned %d", res.Code)
	}
	form.Set("csrf", "wrong-token")
	res = request(handler, "POST", "/profile/password", form, u.cookie(), "")
	if res.Code != http.StatusForbidden {
		t.Fatalf("password change with the wrong form token returned %d", res.Code)
	}

	other, status := u.auth.Login("admin", testAdmin)
	if status != services.AuthOK {
		t.Fatalf("start another session: %d", status)
	}
	form.Set("csrf", u.adminSession.CSRF)
	res = request(handler, "POST", "/profile/password", form, u.cookie(), "")
	if res.Code != http.StatusSeeOther || res.Header().Get("Location") != "/profile/password?changed=1" {
		t.Fatalf("change password: %d %s", res.Code, res.Body)
	}
	current := responseCookie(t, res, sessionCookie)
	for _, previous := range []*http.Cookie{u.cookie(), {Name: sessionCookie, Value: other.ID}} {
		if got := request(handler, "GET", "/dashboard", nil, previous, "").Code; got != http.StatusUnauthorized {
			t.Errorf("previous session still has access: %d", got)
		}
	}
	res = request(handler, "GET", "/profile/password?changed=1", nil, current, "")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "Password changed.") {
		t.Fatalf("password change confirmation: %d %s", res.Code, res.Body)
	}

	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(current)
	form.Set("csrf", u.session(r).CSRF)
	res = request(handler, "POST", "/profile/password", form, current, "")
	if res.Code != http.StatusForbidden || !strings.Contains(res.Body.String(), "The current password is incorrect.") {
		t.Fatalf("password change with the previous password: %d %s", res.Code, res.Body)
	}

	reopened, err := services.OpenAuth(u.file)
	if err != nil {
		t.Fatal(err)
	}
	if _, status := reopened.Login("admin", updated); status != services.AuthOK {
		t.Fatalf("new password rejected after reopening storage: %d", status)
	}
	if _, status := reopened.Login("admin", testAdmin); status != services.AuthUnauthorized {
		t.Fatalf("previous password still works after reopening storage: %d", status)
	}
}
