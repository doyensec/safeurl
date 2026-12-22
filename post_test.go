package safeurl

import (
	"net/http"
	"net/http/httptest"
	urllib "net/url"
	"strings"
	"testing"
)

func TestPostSetsContentTypeHeader(t *testing.T) {
	var gotCT string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := GetConfigBuilder().
		SetAllowedIPs("127.0.0.1").
		SetAllowedPorts(portFromURL(t, srv.URL)).
		Build()
	client := Client(cfg)

	t.Run("Post sets Content-Type", func(t *testing.T) {
		gotCT = ""
		resp, err := client.Post(srv.URL, "application/json", strings.NewReader(`{"ok":true}`))
		if err != nil {
			t.Fatalf("Post failed: %v", err)
		}
		resp.Body.Close()
		if gotCT != "application/json" {
			t.Fatalf("Content-Type = %q, want %q", gotCT, "application/json")
		}
	})

	t.Run("PostForm sets form Content-Type", func(t *testing.T) {
		gotCT = ""
		resp, err := client.PostForm(srv.URL, urllib.Values{"k": {"v"}})
		if err != nil {
			t.Fatalf("PostForm failed: %v", err)
		}
		resp.Body.Close()
		if gotCT != "application/x-www-form-urlencoded" {
			t.Fatalf("Content-Type = %q, want %q", gotCT, "application/x-www-form-urlencoded")
		}
	})
}

func portFromURL(t *testing.T, rawURL string) int {
	t.Helper()
	u, err := urllib.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	for i := 0; i < len(u.Port()); i++ {
		port = port*10 + int(u.Port()[i]-'0')
	}
	return port
}
