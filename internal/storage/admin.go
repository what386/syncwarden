package storage

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"os"
	"strings"

	"golang.org/x/crypto/scrypt"
)

// AdminCredential holds the persisted password verifier for the local administrator.
type AdminCredential struct {
	password adminPassword
}

type adminPassword struct {
	Salt []byte `json:"salt"`
	Hash []byte `json:"scrypt"`
}

// AdminPath returns the credential file associated with a settings file.
func AdminPath(settingsPath string) string {
	return strings.TrimSuffix(settingsPath, ".json") + ".admin.json"
}

func LoadAdmin(path string) (AdminCredential, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return AdminCredential{}, err
	}
	var admin adminPassword
	if err := json.Unmarshal(data, &admin); err != nil || len(admin.Salt) != 16 || len(admin.Hash) != 32 {
		return AdminCredential{}, errors.New("invalid administrator credential file")
	}
	return AdminCredential{password: admin}, nil
}

// CreateAdmin writes a verifier without replacing an existing administrator.
func CreateAdmin(path, password string) (AdminCredential, error) {
	return writeAdmin(path, password, atomicCreate)
}

// ReplaceAdmin writes a fresh verifier for the administrator.
// It returns that verifier even if flushing the directory failed after publication.
func ReplaceAdmin(path, password string) (AdminCredential, error) {
	return writeAdmin(path, password, AtomicWrite)
}

func writeAdmin(path, password string, publish func(string, []byte) error) (AdminCredential, error) {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	admin := adminPassword{Salt: salt, Hash: passwordHash(password, salt)}
	data, err := json.Marshal(admin)
	if err != nil {
		return AdminCredential{}, err
	}
	if err := publish(path, data); err != nil {
		if written, readErr := os.ReadFile(path); readErr == nil && bytes.Equal(written, data) {
			return AdminCredential{password: admin}, err
		}
		return AdminCredential{}, err
	}
	return AdminCredential{password: admin}, nil
}

func (a AdminCredential) Configured() bool { return a.password.Hash != nil }

func (a AdminCredential) Matches(password string) bool {
	return a.Configured() && subtle.ConstantTimeCompare(passwordHash(password, a.password.Salt), a.password.Hash) == 1
}

func passwordHash(password string, salt []byte) []byte {
	// The fixed scrypt parameters satisfy the key derivation constraints.
	hash, _ := scrypt.Key([]byte(password), salt, 1<<15, 8, 3, 32)
	return hash
}
