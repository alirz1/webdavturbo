package admin

import (
	"net/http"
	"os"
	"testing"
)

// TestDevServer serves the settings app for manual checks:
//
//	WEBDAVTURBO_ADMIN_DEV=127.0.0.1:18200 WEBDAVTURBO_ADMIN_CONFIG=/path.yaml go test -run TestDevServer ./internal/admin
func TestDevServer(t *testing.T) {
	addr := os.Getenv("WEBDAVTURBO_ADMIN_DEV")
	if addr == "" {
		t.Skip("set WEBDAVTURBO_ADMIN_DEV to run")
	}
	h := New(Options{
		ConfigPath: os.Getenv("WEBDAVTURBO_ADMIN_CONFIG"),
		Version:    "dev",
		Authenticate: func(r *http.Request) (string, error) {
			if r.Header.Get("X-Syno-Token") != "devtoken" {
				return "", &AuthError{[]string{"page sent no SynoToken"}}
			}
			return "ali", nil
		},
		IsAdmin: func(string) bool { return true },
		Folders: func() []Folder {
			return []Folder{{Name: "share", Path: "/tmp/lt/share", Accessible: true, Writable: true}, {Name: "photo", Path: "/volume1/photo", Accessible: true}}
		},
		Principals: func() ([]string, []string) {
			return []string{"ali", "bob", "guest-tv"}, []string{"administrators", "users", "family"}
		},
	})
	mux := http.NewServeMux()
	mux.Handle("/", h)
	// WEBDAVTURBO_ADMIN_DEV_LOGIN=1 makes the fake DSM hand out the session token.
	mux.HandleFunc("/webman/login.cgi", func(w http.ResponseWriter, r *http.Request) {
		if os.Getenv("WEBDAVTURBO_ADMIN_DEV_LOGIN") != "" {
			w.Write([]byte(`{"SynoToken":"devtoken","success":true}`))
			return
		}
		w.Write([]byte(`{"success":false}`))
	})
	t.Fatal(http.ListenAndServe(addr, mux))
}
