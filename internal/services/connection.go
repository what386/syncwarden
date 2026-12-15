package services

import (
	"context"
	"net/url"
	"strings"
	"time"

	"syncwarden/internal/storage"
)

// TestConnection validates a draft endpoint and returns its connection failures.
func (s *Service) TestConnection(ctx context.Context, values url.Values) (failure string, err error) {
	file, err := storage.OpenSettings(s.file)
	if err != nil {
		return "", err
	}
	endpoint, err := file.ConnectionEndpoint(values)
	if err != nil {
		return "", err
	}
	const timeout = 30 * time.Second
	cfg := storage.Config{
		Endpoints: []storage.Endpoint{endpoint},
		Sync:      storage.Sync{CLITimeout: timeout, LoginAttempts: 1},
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	report := NewDiagnoser(cfg).CheckConnection(ctx)
	var failures []string
	for _, check := range report.Checks {
		if !check.OK {
			failures = append(failures, check.Check+": "+redact(cfg, check.Detail))
		}
	}
	return strings.Join(failures, "\n"), nil
}
