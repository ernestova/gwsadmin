package main

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// Config is the local state written by `gwsadmin setup`.
type Config struct {
	ProjectID string `json:"project_id"`
	// SAEmail is the service account's email address.
	SAEmail string `json:"service_account_email"`
	// SAClientID is the numeric unique ID that is authorized for domain-wide delegation.
	SAClientID string `json:"service_account_client_id"`
	// AdminEmail is the administrator impersonated for Directory and admin calls.
	AdminEmail string `json:"admin_email"`
	// AuthMode is "key" (local JSON key) or "keyless" (signing through IAM Credentials).
	AuthMode string `json:"auth_mode"`
	// KeyFile is the path of the service account key ("key" mode only).
	KeyFile string `json:"key_file,omitempty"`
}

// configDir is GWSADMIN_CONFIG_DIR, or %AppData%\gwsadmin on Windows, or
// ~/.config/gwsadmin elsewhere.
func configDir() string {
	if d := os.Getenv("GWSADMIN_CONFIG_DIR"); d != "" {
		return d
	}
	if runtime.GOOS == "windows" {
		if d, err := os.UserConfigDir(); err == nil {
			return filepath.Join(d, "gwsadmin")
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".config", "gwsadmin")
}

func configPath() string { return filepath.Join(configDir(), "config.json") }

func loadConfig() (*Config, error) {
	data, err := os.ReadFile(configPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no configuration at %s; run first: gwsadmin setup --admin <admin@domain>", configPath())
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", configPath(), err)
	}
	if c.SAEmail == "" || c.AdminEmail == "" {
		return nil, fmt.Errorf("%s is incomplete; run gwsadmin setup again", configPath())
	}
	return &c, nil
}

func saveConfig(c *Config) error {
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(configPath(), append(data, '\n'), 0o600)
}

// writeCSV writes a CSV report readable only by the current user.
func writeCSV(path string, header []string, rows [][]string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	if err := w.Write(header); err != nil {
		f.Close()
		return err
	}
	if err := w.WriteAll(rows); err != nil {
		f.Close()
		return err
	}
	w.Flush()
	if err := w.Error(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
