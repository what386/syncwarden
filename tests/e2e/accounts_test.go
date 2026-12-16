//go:build e2e

package e2e

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"

	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
	"syncwarden/internal/vault"
)

// Provisioning is test-only. Production authentication and vault operations still use bw.
// Bitwarden's type-2 cipher: AES-CBC with random IV, PKCS#7 padding and HMAC-SHA256.
func encrypt(key, data []byte) string {
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		panic(err)
	}
	padding := aes.BlockSize - len(data)%aes.BlockSize
	plain := append([]byte{}, data...)
	for range padding {
		plain = append(plain, byte(padding))
	}
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		panic(err)
	}
	out := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, plain)
	mac := hmac.New(sha256.New, key[32:])
	mac.Write(iv)
	mac.Write(out)
	b64 := base64.StdEncoding.EncodeToString
	return "2." + b64(iv) + "|" + b64(out) + "|" + b64(mac.Sum(nil))
}

func (e *environment) account(role string) *account {
	e.t.Helper()
	endpoint, caCert := e.container(role)
	email := role + "-" + randomID() + "@example.invalid"
	password := "Disposable fixture password " + randomID()
	master := pbkdf2.Key([]byte(password), []byte(strings.ToLower(email)), 600000, 32, sha256.New)
	hash := base64.StdEncoding.EncodeToString(pbkdf2.Key(master, []byte(password), 1, 32, sha256.New))
	stretched := make([]byte, 64)
	for i, label := range []string{"enc", "mac"} {
		if _, err := io.ReadFull(hkdf.Expand(sha256.New, master, []byte(label)), stretched[i*32:(i+1)*32]); err != nil {
			e.t.Fatal(err)
		}
	}
	key := make([]byte, 64)
	if _, err := rand.Read(key); err != nil {
		e.t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		e.t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		e.t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		e.t.Fatal(err)
	}
	signup, _ := json.Marshal(vault.Object{"email": email, "name": "Syncwarden fixture " + role})
	const registerPath = "/identity/accounts/register"
	response := e.requestBody("POST", endpoint+registerPath+"/send-verification-email", "", "application/json", signup)
	var verificationToken string
	if err := json.Unmarshal(response, &verificationToken); err != nil {
		e.t.Fatalf("decode fixture registration token: %v", err)
	}
	if verificationToken == "" {
		e.t.Fatal("fixture registration returned no verification token")
	}
	kdf := vault.Object{"kdfType": 0, "iterations": 600000}
	registration, _ := json.Marshal(vault.Object{
		"email":                  email,
		"emailVerificationToken": verificationToken,
		"masterPasswordAuthentication": vault.Object{
			"kdf": kdf, "salt": email, "hash": hash,
		},
		"masterPasswordUnlock": vault.Object{
			"kdf": kdf, "salt": email, "key": encrypt(stretched, key),
		},
		"keys": vault.Object{
			"publicKey": base64.StdEncoding.EncodeToString(public), "encryptedPrivateKey": encrypt(key, private),
		},
	})
	e.request("POST", endpoint+registerPath+"/finish", "", "application/json", registration)
	form := url.Values{"grant_type": {"password"}, "scope": {"api offline_access"}, "client_id": {"cli"}, "username": {email}, "password": {hash}, "deviceType": {"8"}, "deviceIdentifier": {syncing.DeviceID(email)}, "deviceName": {"syncwarden-e2e"}}
	auth := e.request("POST", endpoint+"/identity/connect/token", "", "application/x-www-form-urlencoded", []byte(form.Encode()))
	token := vault.Text(auth["access_token"])
	if token == "" {
		e.t.Fatal("fixture password login returned no access token")
	}
	verification, _ := json.Marshal(vault.Object{"masterPasswordHash": hash})
	apiKey := e.request("POST", endpoint+"/api/accounts/api-key", token, "application/json", verification)
	profile := e.request("GET", endpoint+"/api/accounts/profile", token, "", nil)
	id, secret := vault.Text(profile["id"]), vault.Text(apiKey["apiKey"])
	if id == "" || secret == "" {
		e.t.Fatal("fixture API key provisioning failed")
	}
	a := &account{e: e, dir: filepath.Join(e.root, role+"-fixture"), settings: storage.Account{Server: endpoint, ClientID: "user." + id, ClientSecret: secret, Password: password, CLI: e.bw, CACert: caCert}}
	// Share the fixture session with direct CLI commands. A second unlock can
	// replace the protected session key used by the original client.
	fixture := a.settings
	fixture.CLI = filepath.Join(e.root, role+"-bw")
	bw := "'" + strings.ReplaceAll(e.bw, "'", "'\"'\"'") + "'"
	wrapper := "#!/bin/sh\n" +
		"if [ \"$1\" != unlock ]; then exec " + bw + " \"$@\"; fi\n" +
		"umask 077\n" +
		"session=\"$BITWARDENCLI_APPDATA_DIR/fixture-session\"\n" +
		bw + " \"$@\" > \"$session\" || exit \"$?\"\n" +
		"cat \"$session\"\n"
	if err := os.WriteFile(fixture.CLI, []byte(wrapper), 0700); err != nil {
		e.t.Fatal(err)
	}
	a.cli = vault.NewCLI(fixture, a.dir, storage.Sync{CLITimeout: 2 * time.Minute, LoginAttempts: 3, RetryDelay: time.Second})
	e.t.Cleanup(a.cli.Close)
	if err := a.cli.Login(context.Background()); err != nil {
		e.t.Fatal(err)
	}
	session, err := os.ReadFile(filepath.Join(a.dir, "fixture-session"))
	if err != nil {
		e.t.Fatal(err)
	}
	a.session = strings.TrimSpace(string(session))
	return a
}
