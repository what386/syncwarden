package syncing

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"syncwarden/internal/storage"
	"syncwarden/internal/vault"
)

type APIError struct {
	Status       int
	RetryAfter   time.Duration
	Message      string
	Method       string
	URL          string
	Cause        error
	responseBody string
}

func (e *APIError) Error() string {
	if e.Method != "" {
		if e.Cause != nil {
			return fmt.Sprintf("%s %s: %v", e.Method, e.URL, e.Cause)
		}
		return fmt.Sprintf("%s %s: HTTP %d", e.Method, e.URL, e.Status)
	}
	if e.Status != 0 {
		return fmt.Sprintf("vault API request failed (HTTP %d)", e.Status)
	}
	if e.Message != "" {
		return e.Message
	}
	return "vault API request failed"
}
func (e *APIError) Unwrap() error { return e.Cause }

// ResponseBody returns the bounded identity error response for connection diagnostics.
func (e *APIError) ResponseBody() string { return e.responseBody }
func ServerURLs(server string) (string, string, error) {
	server, err := storage.ServerURL(server)
	if err != nil {
		return "", "", err
	}
	u, _ := url.Parse(server)
	if (u.Host == "vault.bitwarden.com" || u.Host == "vault.bitwarden.eu") && u.Path == "" {
		suffix := strings.TrimPrefix(u.Host, "vault.")
		return u.Scheme + "://api." + suffix, u.Scheme + "://identity." + suffix, nil
	}
	return server + "/api", server + "/identity", nil
}
func DeviceID(name string) string {
	namespace, _ := hex.DecodeString("6ba7b8119dad11d180b400c04fd430c8")
	hash := sha1.New()
	hash.Write(namespace)
	hash.Write([]byte(name))
	data := hash.Sum(nil)[:16]
	data[6] = data[6]&0x0f | 0x50
	data[8] = data[8]&0x3f | 0x80
	encoded := hex.EncodeToString(data)
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:]
}

type API struct {
	Account                    storage.Account
	Device                     string
	Client                     *http.Client
	Now                        func() time.Time
	apiURL, identityURL, token string
	expires                    time.Time
	clientVersion              string
	recoveredRevision          bool
}

func NewAPI(a storage.Account, device string, timeout time.Duration) (*API, error) {
	api, identity, err := ServerURLs(a.Server)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if a.CACert != "" {
		roots, err := storage.CertificatePool(a.CACert)
		if err != nil {
			return nil, err
		}
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{RootCAs: roots}
		client.Transport = transport
	}
	return &API{Account: a, Device: device, Client: client, Now: time.Now, apiURL: api, identityURL: identity}, nil
}
func retryAfter(value string, now time.Time) time.Duration {
	if n, err := strconv.ParseInt(value, 10, 64); err == nil {
		if n <= 0 {
			return 0
		}
		if n > int64((1<<63-1)/int64(time.Second)) {
			return time.Duration(1<<63 - 1)
		}
		return time.Duration(n) * time.Second
	}
	if date, err := http.ParseTime(value); err == nil && date.After(now) {
		return date.Sub(now)
	}
	return 0
}
func (a *API) request(ctx context.Context, method, address string, body []byte, authenticated bool) (any, error) {
	req, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return nil, &APIError{Message: "invalid API request"}
	}
	req.Header.Set("User-Agent", "syncwarden/0.1.0")
	if a.clientVersion != "" {
		req.Header.Set("Bitwarden-Client-Version", a.clientVersion)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if authenticated {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	response, err := a.Client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &APIError{Method: method, URL: address, Cause: err}
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		failure := &APIError{Method: method, URL: address, Status: response.StatusCode, RetryAfter: retryAfter(response.Header.Get("Retry-After"), a.Now())}
		if !authenticated {
			const limit = 8 << 10
			body, _ := io.ReadAll(io.LimitReader(response.Body, limit+1))
			failure.responseBody = strings.TrimSpace(string(body[:min(len(body), limit)]))
			if len(body) > limit {
				failure.responseBody += "\n[Response truncated]"
			}
		}
		return nil, failure
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20+1))
	if err != nil || len(data) > 1<<20 {
		return nil, &APIError{Message: "invalid API response"}
	}
	var value any
	if err := vault.Decode(data, &value); err != nil {
		return nil, &APIError{Message: "invalid API JSON response"}
	}
	return value, nil
}

func (a *API) authenticate(ctx context.Context) error {
	if a.clientVersion == "" && a.Account.CLI != "" {
		version, err := a.detectCLIVersion(ctx)
		if err != nil {
			return fmt.Errorf("detect Bitwarden CLI version: %w", err)
		}
		a.clientVersion = version
	}
	body := url.Values{"grant_type": {"client_credentials"}, "scope": {"api"}, "client_id": {a.Account.ClientID}, "client_secret": {a.Account.ClientSecret}, "deviceType": {"8"}, "deviceIdentifier": {a.Device}, "deviceName": {"syncwarden"}}
	data, err := a.request(ctx, "POST", a.identityURL+"/connect/token", []byte(body.Encode()), false)
	if err != nil {
		return err
	}
	obj := vault.Obj(data)
	token := vault.Text(obj["access_token"])
	if token == "" {
		return &APIError{Message: "identity server returned no token"}
	}
	seconds := 300
	raw, ok := obj["expires_in"]
	if ok {
		var valid bool
		seconds, valid = vault.Integer(raw)
		if text, ok := raw.(string); ok {
			n, e := strconv.ParseInt(text, 10, 64)
			seconds = int(n)
			valid = e == nil && int64(seconds) == n
		}
		if !valid || seconds <= 0 || int64(seconds) > int64((1<<63-1)/int64(time.Second)) {
			return &APIError{Message: "identity server returned invalid token expiration"}
		}
	}
	a.token = token
	a.expires = a.Now().Add(time.Duration(seconds)*time.Second - min(30*time.Second, time.Duration(seconds)*time.Second/10))
	return nil
}

func (a *API) detectCLIVersion(ctx context.Context) (string, error) {
	profile, err := os.MkdirTemp("", "syncwarden-bw-version-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(profile)

	cli := vault.NewCLI(storage.Account{CLI: a.Account.CLI}, profile, storage.Sync{CLITimeout: a.Client.Timeout})
	output, err := cli.Version(ctx)
	if err != nil {
		return "", err
	}
	version := vault.ParseCLIVersion(output)
	if version == "" {
		return "", errors.New("unrecognized output from bw --version")
	}
	return version, nil
}
func (a *API) Revision(ctx context.Context) (int64, error) {
	a.recoveredRevision = false
	if a.token == "" || !a.Now().Before(a.expires) {
		if err := a.authenticate(ctx); err != nil {
			return 0, err
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		data, err := a.request(ctx, "GET", a.apiURL+"/accounts/revision-date", nil, true)
		if err != nil {
			var failure *APIError
			if attempt == 0 && errors.As(err, &failure) && failure.Status == 401 {
				if err := a.authenticate(ctx); err != nil {
					return 0, err
				}
				continue
			}
			return 0, err
		}
		number, ok := data.(json.Number)
		if !ok {
			return 0, &APIError{Message: "account revision must be a nonnegative integer"}
		}
		n, e := number.Int64()
		if e != nil || n < 0 {
			return 0, &APIError{Message: "account revision must be a nonnegative integer"}
		}
		a.recoveredRevision = attempt > 0
		return n, nil
	}
	return 0, &APIError{Message: "cannot fetch account revision"}
}
