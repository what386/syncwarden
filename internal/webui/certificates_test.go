package webui

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"syncwarden/internal/storage"
)

func fixtureCertificate(t *testing.T, isCA bool) []byte {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), IsCA: isCA, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	if isCA {
		template.KeyUsage = x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func uploadCertificateRequest(t *testing.T, handler http.Handler, cookie *http.Cookie, csrf, name string, data []byte, accept string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	if err := form.WriteField("csrf", csrf); err != nil {
		t.Fatal(err)
	}
	part, err := form.CreateFormFile("certificate", name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/settings/certificates", &body)
	r.Header.Set("Content-Type", form.FormDataContentType())
	r.Header.Set("Accept", accept)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, r)
	return res
}

func TestUploadAndSelectCACertificates(t *testing.T) {
	u := testUI(t)
	h := u.handler()
	der := fixtureCertificate(t, true)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	upload := func(name string, data []byte, accept string) *httptest.ResponseRecorder {
		return uploadCertificateRequest(t, h, u.cookie(), u.adminSession.CSRF, name, data, accept)
	}
	if got := uploadCertificateRequest(t, h, nil, "", "private CA.pem", ca, "").Code; got != http.StatusUnauthorized {
		t.Fatalf("unauthenticated upload returned %d", got)
	}
	if got := uploadCertificateRequest(t, h, u.cookie(), "wrong-token", "private CA.pem", ca, "").Code; got != http.StatusForbidden {
		t.Fatalf("bad upload token returned %d", got)
	}
	if res := upload("leaf.cer", fixtureCertificate(t, false), "application/json"); res.Code != http.StatusBadRequest {
		t.Fatalf("leaf certificate upload returned %d: %s", res.Code, res.Body)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("fixture")})
	if res := upload("with-key.pem", append(bytes.Clone(ca), key...), "application/json"); res.Code != http.StatusBadRequest {
		t.Fatalf("upload containing a key returned %d: %s", res.Code, res.Body)
	}
	if res := upload("private CA.pem", ca, "application/json"); res.Code != http.StatusCreated ||
		!strings.Contains(res.Body.String(), `"value":"certificates/private CA.pem"`) {
		t.Fatalf("PEM upload returned %d: %s", res.Code, res.Body)
	}
	if res := upload("private CA.pem", der, "application/json"); res.Code != http.StatusCreated {
		t.Fatalf("retrying the same certificate returned %d: %s", res.Code, res.Body)
	}
	if res := upload("private CA.pem", fixtureCertificate(t, true), "application/json"); res.Code != http.StatusConflict {
		t.Fatalf("overwriting existing CA returned %d: %s", res.Code, res.Body)
	}
	if res := upload("office.cer", fixtureCertificate(t, true), ""); res.Code != http.StatusSeeOther ||
		res.Header().Get("Location") != "/settings?certificate=uploaded#ca-certificates" {
		t.Fatalf("DER upload returned %d: %s", res.Code, res.Body)
	}

	page := request(h, "GET", "/endpoints", nil, u.cookie(), "")
	html, _, _ := strings.Cut(page.Body.String(), `<template id="endpoint-template">`)
	if page.Code != http.StatusOK || strings.Count(html, "data-ca-certificate") != 2 ||
		strings.Count(html, `value="certificates/private CA.pem"`) != 2 ||
		strings.Count(html, `value="certificates/office.cer"`) != 2 ||
		strings.Contains(html, "leaf.cer") || strings.Contains(html, "with-key.pem") ||
		strings.Contains(html, "Find each personal API key") {
		t.Fatalf("settings certificate dropdowns: %d %s", page.Code, page.Body)
	}

	form := initialForm(t, u)
	form.Set("endpoint.2.ca_cert", filepath.Join(filepath.Dir(u.file), "certificates", "private CA.pem"))
	if res := request(h, "POST", "/endpoints", form, u.cookie(), ""); res.Code != http.StatusBadRequest {
		t.Fatalf("arbitrary path was accepted: %d %s", res.Code, res.Body)
	}
	form.Set("endpoint.2.ca_cert", "certificates/office.cer")
	if res := request(h, "POST", "/endpoints", form, u.cookie(), ""); res.Code != http.StatusSeeOther {
		t.Fatalf("saving selected CA returned %d: %s", res.Code, res.Body)
	}
	saveAppDefaults(t, u)
	cfg, err := storage.Load(u.file)
	if err != nil || cfg.Endpoints[0].CACert != "" ||
		cfg.Endpoints[1].CACert != filepath.Join(filepath.Dir(u.file), "certificates", "office.cer") {
		t.Fatalf("selected certificate did not survive loading settings: %v", err)
	}

	library := request(h, "GET", "/settings", nil, u.cookie(), "")
	if library.Code != http.StatusOK || !strings.Contains(library.Body.String(), "office.cer") ||
		!strings.Contains(library.Body.String(), "In use") || !strings.Contains(library.Body.String(), "Remove private CA.pem") {
		t.Fatalf("certificate library returned %d: %s", library.Code, library.Body)
	}
	remove := func(name string) *httptest.ResponseRecorder {
		return request(h, "POST", "/settings/certificates/remove",
			url.Values{"certificate": {name}, "csrf": {u.adminSession.CSRF}}, u.cookie(), "")
	}
	if res := remove("office.cer"); res.Code != http.StatusConflict {
		t.Fatalf("removing a CA assigned to an endpoint returned %d: %s", res.Code, res.Body)
	}

	form = endpointFormFor(t, u)
	if form.Get("endpoint.2.ca_cert") != "certificates/office.cer" {
		t.Fatal("saved selection was lost when reopening Settings")
	}
	form.Set("endpoint.2.ca_cert", "")
	if res := request(h, "POST", "/endpoints", form, u.cookie(), ""); res.Code != http.StatusSeeOther {
		t.Fatalf("resetting to system certificates returned %d: %s", res.Code, res.Body)
	}
	cfg, err = storage.Load(u.file)
	if err != nil || cfg.Endpoints[1].CACert != "" {
		t.Fatalf("reset certificate did not survive loading settings: %v", err)
	}
	if res := remove("office.cer"); res.Code != http.StatusSeeOther {
		t.Fatalf("removing an unused CA returned %d: %s", res.Code, res.Body)
	}
	page = request(h, "GET", "/endpoints", nil, u.cookie(), "")
	if strings.Contains(page.Body.String(), "office.cer") || !strings.Contains(page.Body.String(), "private CA.pem") {
		t.Fatal("endpoint dropdowns did not reflect certificate removal")
	}
}
