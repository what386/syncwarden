package webui

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"

	"syncwarden/internal/storage"
)

type certificateUpload struct {
	storage.CertificateOption
	Error string `json:"error,omitempty"`
}

func (u *ui) uploadCertificate(w http.ResponseWriter, r *http.Request) {
	const maxFormSize = storage.MaxCertificateSize + (32 << 10)
	r.Body = http.MaxBytesReader(w, r.Body, maxFormSize)
	if err := r.ParseMultipartForm(maxFormSize); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			u.certificateError(w, r, http.StatusRequestEntityTooLarge, "Choose a certificate file no larger than 1 MiB.")
		} else {
			u.certificateError(w, r, http.StatusBadRequest, "Could not read the certificate upload.")
		}
		return
	}
	defer r.MultipartForm.RemoveAll()
	if !checkFormToken(w, u.session(r).CSRF, r.PostForm.Get("csrf")) {
		return
	}
	file, header, err := r.FormFile("certificate")
	if err != nil {
		u.certificateError(w, r, http.StatusBadRequest, "Choose a CA certificate file.")
		return
	}
	defer file.Close()
	if header.Size > storage.MaxCertificateSize {
		u.certificateError(w, r, http.StatusRequestEntityTooLarge, "Choose a certificate file no larger than 1 MiB.")
		return
	}
	data, err := io.ReadAll(file)
	if err != nil {
		u.certificateError(w, r, http.StatusBadRequest, "Could not read the certificate file.")
		return
	}
	cert, err := u.service.UploadCertificate(header.Filename, data)
	switch {
	case errors.Is(err, storage.ErrInvalidCertificate), errors.Is(err, storage.ErrCertificateName):
		u.certificateError(w, r, http.StatusBadRequest, err.Error())
	case errors.Is(err, storage.ErrCertificateExists):
		u.certificateError(w, r, http.StatusConflict, err.Error())
	case err != nil:
		u.log.Printf("Upload CA certificate: %v", err)
		u.certificateError(w, r, http.StatusInternalServerError, "Could not save the certificate.")
	case r.Header.Get("Accept") == "application/json":
		writeCertificateUpload(w, http.StatusCreated, certificateUpload{CertificateOption: cert})
	default:
		http.Redirect(w, r, "/settings?certificate=uploaded#ca-certificates", http.StatusSeeOther)
	}
}

func (u *ui) certificateError(w http.ResponseWriter, r *http.Request, status int, message string) {
	if r.Header.Get("Accept") == "application/json" {
		writeCertificateUpload(w, status, certificateUpload{Error: message})
		return
	}
	data := u.settingsData()
	data.CertificateError = message
	u.render(w, r, status, "settings", data)
}

func (u *ui) removeCertificate(w http.ResponseWriter, r *http.Request) {
	if !parseForm(w, r, u.session(r).CSRF) {
		return
	}
	err := u.service.RemoveCertificate(r.PostForm.Get("certificate"))
	switch {
	case err == nil:
		http.Redirect(w, r, "/settings?certificate=removed#ca-certificates", http.StatusSeeOther)
	case errors.Is(err, storage.ErrCertificateInUse):
		u.certificateError(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, os.ErrNotExist):
		u.certificateError(w, r, http.StatusNotFound, "Certificate not found.")
	default:
		u.log.Printf("Remove CA certificate: %v", err)
		u.certificateError(w, r, http.StatusInternalServerError, "Could not remove the certificate.")
	}
}

func writeCertificateUpload(w http.ResponseWriter, status int, result certificateUpload) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(result)
}
