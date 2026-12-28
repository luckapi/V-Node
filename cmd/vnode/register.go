package main

import (
	"bufio"
	"bytes"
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

	"golang.org/x/term"
)

// Never accept a registration secret in argv or persist it in the config.
func registerInstance(base string, id int, path string) error {
	base = strings.TrimRight(base, "/")
	u, e := url.Parse(base)
	if e != nil || u.Hostname() == "" || u.Path != "" || strings.ContainsAny(base, "?#") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1" || u.Hostname() == "localhost")) {
		return errors.New("expected HTTPS panel and positive node ID")
	}
	reader := bufio.NewReader(os.Stdin)
	if id == 0 {
		fmt.Fprint(os.Stderr, "Node ID: ")
		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		id, e = strconv.Atoi(strings.TrimSpace(line))
		if e != nil || id <= 0 {
			return errors.New("invalid node ID")
		}
	}
	if id <= 0 {
		return errors.New("invalid node ID")
	}
	fmt.Fprint(os.Stderr, "Registration key: ")
	var key []byte
	if term.IsTerminal(int(os.Stdin.Fd())) {
		key, e = term.ReadPassword(int(os.Stdin.Fd()))
	} else {
		key, e = io.ReadAll(io.LimitReader(reader, 256))
	}
	if e != nil {
		return e
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	saved := false
	defer func() {
		f.Close()
		if !saved {
			os.Remove(path)
		}
	}()
	body, _ := json.Marshal(map[string]int{"node_id": id})
	req, e := http.NewRequest("POST", base+"/api/v2/server/register", bytes.NewReader(body))
	if e != nil {
		return e
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(key)))
	client := http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Do(req)
	if e != nil {
		return errors.New("registration request failed")
	}
	defer res.Body.Close()
	var out struct {
		Node            int `json:"node_id"`
		Token, Instance string
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&out) != nil || out.Node != id || !strings.HasPrefix(out.Token, "vxa_") {
		return errors.New("registration rejected")
	}
	cfg := map[string]any{"panel": map[string]any{"url": base, "token": out.Token, "node_id": id, "bearer_token": true, "vxxpn": true}, "kernel": map[string]string{"type": "singbox"}}
	if e = json.NewEncoder(f).Encode(cfg); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	saved = true
	fmt.Fprintf(os.Stderr, "\nNode %d, registered. Config: %s\n", id, path)
	return nil
}
