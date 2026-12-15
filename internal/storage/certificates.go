package storage

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxCertificateSize = 1 << 20
const certificateDir = "certificates"

type CertificateOption struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type ManagedCertificate struct {
	CertificateOption
	InUse bool
}

func (file SettingsFile) managedCertificates() []ManagedCertificate {
	base := filepath.Dir(file.path)
	inUse := make(map[string]bool)
	for _, endpoint := range file.endpointTables() {
		name, ok := endpoint["ca_cert"].(string)
		if !ok || name == "" {
			continue
		}
		path, err := Path(base, name)
		if err == nil {
			inUse[path] = true
			if target, err := filepath.EvalSymlinks(path); err == nil {
				inUse[target] = true
			}
		}
	}
	certs := make([]ManagedCertificate, 0, len(file.certs))
	for _, cert := range file.certs {
		path := filepath.Join(base, cert.Value)
		used := inUse[path]
		if target, err := filepath.EvalSymlinks(path); err == nil {
			used = used || inUse[target]
		}
		certs = append(certs, ManagedCertificate{CertificateOption: cert, InUse: used})
	}
	return certs
}

var ErrCertificateInUse = errors.New("This certificate is in use. Change the endpoint's certificate before removing it.")

func (file SettingsFile) RemoveCertificate(name string) error {
	for _, cert := range file.managedCertificates() {
		if cert.Name != name {
			continue
		}
		if cert.InUse {
			return ErrCertificateInUse
		}
		path := filepath.Join(filepath.Dir(file.path), cert.Value)
		if err := os.Remove(path); err != nil {
			return err
		}
		return SyncParent(path)
	}
	return os.ErrNotExist
}

func certificateOption(name string) CertificateOption {
	return CertificateOption{Name: name, Value: filepath.Join(certificateDir, name)}
}

func validCertificateName(name string) bool {
	return name != "" && len(name) <= 200 && utf8.ValidString(name) &&
		!strings.HasPrefix(name, ".") && !strings.ContainsAny(name, "/\\:") &&
		strings.IndexFunc(name, unicode.IsControl) == -1
}

func listCACertificates(settingsPath string) ([]CertificateOption, error) {
	entries, err := os.ReadDir(filepath.Join(filepath.Dir(settingsPath), certificateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list CA certificates: %w", err)
	}
	var certs []CertificateOption
	for _, entry := range entries {
		if entry.Type().IsRegular() && validCertificateName(entry.Name()) {
			certs = append(certs, certificateOption(entry.Name()))
		}
	}
	return certs, nil
}

var ErrInvalidCertificate = errors.New("Choose a PEM or DER file containing only CA certificates.")
var ErrCertificateName = errors.New("Choose a certificate with a valid filename.")
var ErrCertificateExists = errors.New("A different certificate already uses that filename. Rename the file and try again.")

func UploadCACertificate(settingsPath, filename string, data []byte) (CertificateOption, error) {
	name := strings.TrimSpace(filename)
	if !validCertificateName(name) {
		return CertificateOption{}, ErrCertificateName
	}
	encoded, err := caPEM(data)
	if err != nil {
		return CertificateOption{}, err
	}
	cert := certificateOption(name)
	path := filepath.Join(filepath.Dir(settingsPath), cert.Value)
	err = atomicCreate(path, encoded)
	if errors.Is(err, os.ErrExist) {
		// A retry of the same upload is safe. Never replace a CA used by a vault.
		if info, statErr := os.Lstat(path); statErr == nil && info.Mode().IsRegular() {
			if existing, readErr := os.ReadFile(path); readErr == nil && bytes.Equal(existing, encoded) {
				return cert, nil
			}
		}
		return CertificateOption{}, ErrCertificateExists
	}
	return cert, err
}

// caPEM normalizes the upload to the format used by Go and the Bitwarden CLI.
// Only parsed CA certificates are written, including when the input is a bundle.
func caPEM(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data) > MaxCertificateSize {
		return nil, ErrInvalidCertificate
	}
	var result bytes.Buffer
	rest := bytes.TrimSpace(data)
	if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
		rest = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data})
	}
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, ErrInvalidCertificate
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, ErrInvalidCertificate
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.BasicConstraintsValid || !cert.IsCA {
			return nil, ErrInvalidCertificate
		}
		if err := pem.Encode(&result, block); err != nil {
			return nil, err
		}
		rest = bytes.TrimSpace(next)
	}
	return result.Bytes(), nil
}
