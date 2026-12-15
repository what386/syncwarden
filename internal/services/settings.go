package services

import (
	"errors"
	"net/url"

	"syncwarden/internal/storage"
)

func (s *Service) SaveSettings(values url.Values) (storage.SettingsPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := storage.OpenSettings(s.file)
	if err != nil {
		return storage.SettingsPage{}, err
	}
	page, err := file.Edit(values)
	if err != nil {
		return page, err
	}
	return page, s.persistSettings(&file)
}

func (s *Service) SaveEndpoints(values url.Values) (storage.EndpointsPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := storage.OpenSettings(s.file)
	if err != nil {
		return storage.EndpointsPage{}, err
	}
	page, err := file.EditEndpoints(values)
	if err != nil {
		return page, err
	}
	return page, s.persistSettings(&file)
}

// persistSettings is called with the service mutex held.
func (s *Service) persistSettings(file *storage.SettingsFile) error {
	if s.ctx.Err() != nil {
		return errors.New("Syncwarden is shutting down.")
	}
	if s.active != "" {
		return errBusy
	}
	cfg, err := file.Save()
	if cfg != nil {
		s.apply(*cfg)
	} else if err == nil {
		if s.cancelWatch != nil {
			s.cancelWatch()
			s.cancelWatch = nil
		}
		s.cfg = storage.Config{}
		if _, loadErr := storage.Load(s.file); loadErr != nil {
			s.configErr = loadErr.Error()
		}
	}
	var writeErr *storage.SettingsWriteError
	if errors.As(err, &writeErr) {
		s.log.Printf("Could not SaveSettings configuration: %v", writeErr.Err)
	}
	return err
}

func (s *Service) SetAutomaticSync(enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.configured() {
		return errors.New("Save your vault settings first.")
	}
	if s.cfg.Sync.Automatic == enabled {
		return nil
	}
	file, err := storage.OpenSettings(s.file)
	if err != nil {
		return err
	}
	file.SetAutomaticSync(enabled)
	return s.persistSettings(&file)
}

func (s *Service) ReadSettings() (storage.SettingsPage, error) {
	file, err := storage.OpenSettings(s.file)
	if err != nil {
		return storage.SettingsPage{}, err
	}
	return file.Page(), nil
}

func (s *Service) ReadEndpoints() (storage.EndpointsPage, error) {
	file, err := storage.OpenSettings(s.file)
	if err != nil {
		return storage.EndpointsPage{}, err
	}
	return file.Endpoints(), nil
}

func (s *Service) UploadCertificate(name string, data []byte) (storage.CertificateOption, error) {
	return storage.UploadCACertificate(s.file, name, data)
}

func (s *Service) RemoveCertificate(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := storage.OpenSettings(s.file)
	if err != nil {
		return err
	}
	return file.RemoveCertificate(name)
}
