package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/luckapi/v-node/internal/config"
)

var panelToken = regexp.MustCompile(`^vxa_[A-Za-z0-9_-]{32,128}$`)
var panelCode = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)

// Reserve an identity file before spending a registration use. A failed or
// ambiguous exchange must not silently consume a second one on retry.
func registerPanel(inst *config.Config, input io.Reader, root, credentials string, existing bool) (string, error) {
	p := inst.Panel
	if credentials != "" {
		raw, err := os.ReadFile(credentials)
		if err != nil {
			return "", err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
			if key == p.TokenEnv {
				if !panelToken.MatchString(value) {
					return "", errors.New("invalid VxxPN credential")
				}
				return value, nil
			}
		}
	}
	if existing {
		return "", errors.New("missing VxxPN credential; restore credentials.env")
	}
	binding := fmt.Sprintf("%s|%d", p.URL, p.NodeID)
	path := filepath.Join(root, fmt.Sprintf(".vxxpn-%x", sha256.Sum256([]byte(binding))))
	if raw, err := os.ReadFile(path); err == nil {
		if !panelToken.Match(raw) {
			return "", errors.New("incomplete registration; verify panel instance before retrying")
		}
		return string(raw), nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	raw, err := io.ReadAll(io.LimitReader(input, 130))
	code := strings.TrimSpace(string(raw))
	if err != nil || !panelCode.MatchString(code) || strings.HasPrefix(code, "vxa_") || strings.HasPrefix(code, "reg_") {
		return "", errors.New("expected a VxxPN registration code")
	}
	body, _ := json.Marshal(map[string]int{"node_id": p.NodeID})
	req, err := http.NewRequest(http.MethodPost, p.URL+"/api/v2/server/register", bytes.NewReader(body))
	if err != nil {
		return "", errors.New("invalid registration endpoint")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+code)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	client := http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("registration outcome unknown; check panel before retrying")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		if resp.StatusCode >= 400 && resp.StatusCode < 500 {
			os.Remove(path)
		}
		return "", fmt.Errorf("VxxPN registration rejected (HTTP %d)", resp.StatusCode)
	}
	var result struct {
		Node  int    `json:"node_id"`
		Token string `json:"token"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result) != nil || result.Node != p.NodeID || !panelToken.MatchString(result.Token) {
		return "", errors.New("invalid registration response")
	}
	if _, err = f.WriteString(result.Token); err != nil {
		return "", err
	}
	if err = f.Sync(); err != nil {
		return "", err
	}
	return result.Token, nil
}

func preservePanelFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0600)
}
