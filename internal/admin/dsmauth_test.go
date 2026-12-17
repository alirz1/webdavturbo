package admin

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeDSM installs stand-ins for authenticate.cgi and login.cgi that behave
// like DSM 7: the user is known only with the session cookie and its token.
func fakeDSM(t *testing.T, loginOut string) {
	t.Helper()
	dir := t.TempDir()
	auth := filepath.Join(dir, "authenticate.cgi")
	login := filepath.Join(dir, "login.cgi")
	os.WriteFile(auth, []byte(`#!/bin/sh
case "$HTTP_COOKIE" in *id=sess*) ;; *) exit 0;; esac
[ "$QUERY_STRING" = "SynoToken=good" ] && [ "$HTTP_X_SYNO_TOKEN" = "good" ] && [ "$REQUEST_METHOD" = GET ] && echo ali
exit 0
`), 0o755)
	os.WriteFile(login, []byte("#!/bin/sh\n[ -z \"$QUERY_STRING\" ] || exit 1\nprintf 'Content-Type: application/json\\r\\n\\r\\n%s' '"+loginOut+"'\n"), 0o755)
	oa, ol := dsmAuthenticate, dsmLogin
	dsmAuthenticate, dsmLogin = auth, login
	t.Cleanup(func() { dsmAuthenticate, dsmLogin = oa, ol })
	t.Setenv("HTTP_COOKIE", "id=sess; _SSID=x")
	t.Setenv("QUERY_STRING", "api=state")
	t.Setenv("REQUEST_METHOD", "POST")
}

func TestDSMUserPageToken(t *testing.T) {
	fakeDSM(t, `{"result":"error"}`)
	r := httptest.NewRequest("GET", "/?api=state", nil)
	r.Header.Set("Cookie", "id=sess")
	r.Header.Set("X-Syno-Token", "good")
	if u, err := dsmUser(r); u != "ali" || err != nil {
		t.Fatalf("got %q %v", u, err)
	}
}

func TestDSMUserLoginToken(t *testing.T) {
	fakeDSM(t, `{"SynoToken" : "good", "result" : "success"}`)
	r := httptest.NewRequest("GET", "/?api=state", nil)
	if u, err := dsmUser(r); u != "ali" || err != nil {
		t.Fatalf("got %q %v", u, err)
	}
}

func TestDSMUserFailureDetails(t *testing.T) {
	fakeDSM(t, `{"result":"error"}`)
	r := httptest.NewRequest("GET", "/?api=state", nil)
	r.Header.Set("Cookie", "id=sess")
	r.Header.Set("X-Syno-Token", "bad")
	u, err := dsmUser(r)
	ae, ok := err.(*AuthError)
	if u != "" || !ok {
		t.Fatalf("got %q %v", u, err)
	}
	d := strings.Join(ae.Details, "\n")
	if !strings.Contains(d, "cookies sent: id") || !strings.Contains(d, "login.cgi gave no SynoToken") || strings.Contains(d, "bad") {
		t.Fatalf("details:\n%s", d)
	}
}
