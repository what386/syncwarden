package storage

import (
	"crypto/x509"
	"fmt"
	"os"
)

// CertificatePool extends system trust for one account, without changing global trust.
func CertificatePool(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate %q: %w", path, err)
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("CA certificate %q contains no valid PEM certificates", path)
	}
	return roots, nil
}
