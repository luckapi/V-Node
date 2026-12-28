package main

import (
	"github.com/luckapi/v-node/internal/config"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestRegisterInstance(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer site_secret" || r.URL.RequestURI() != "/api/v2/server/register" || string(b) != `{"node_id":17}` {
			t.Error("wrong registration request")
		}
		io.WriteString(w, `{"token":"vxa_instance","node_id":17,"instance":"lab"}`)
	}))
	defer server.Close()
	file := t.TempDir() + "/node.yml"
	old := os.Stdin
	defer func() { os.Stdin = old }()
	for i := 0; i < 2; i++ {
		reader, writer, e := os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		os.Stdin = reader
		io.WriteString(writer, "17\nsite_secret\n")
		writer.Close()
		e = registerInstance(server.URL, 0, file)
		reader.Close()
		if i == 0 && e != nil || i == 1 && !os.IsExist(e) {
			t.Fatal("registration or overwrite check failed", e)
		}
	}
	b, _ := os.ReadFile(file)
	stat, _ := os.Stat(file)
	cfg, e := config.Load(file)
	if e != nil || !cfg.Panel.VxxPN || !cfg.Panel.BearerToken || cfg.Panel.NodeID != 17 || cfg.Panel.Token != "vxa_instance" || strings.Contains(string(b), "site_secret") || stat.Mode().Perm() != 0600 {
		t.Fatal("invalid stored configuration", e)
	}
}
