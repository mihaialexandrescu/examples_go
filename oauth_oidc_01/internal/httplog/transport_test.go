package httplog

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"authdemo/internal/narrate"
)

// A token-endpoint lookalike: secrets go in (form) and come out (JSON).
func TestTransportRedactsAndPreservesBodies(t *testing.T) {
	const (
		secret  = "client-secret-value-1234567890"
		code    = "authorization-code-abcdefghij"
		access  = "gho_accesstokenvalue0123456789"
		refresh = "ghr_refreshtokenvalue012345678"
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.PostForm.Get("client_secret") != secret {
			t.Errorf("server did not receive the original body; got %v", r.PostForm)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-OAuth-Scopes", "read:user, user:email")
		io.WriteString(w, `{"access_token":"`+access+`","refresh_token":"`+refresh+`","scope":"read:user"}`)
	}))
	defer srv.Close()

	var out bytes.Buffer
	hc := NewClient(narrate.New(&out))
	resp, err := hc.PostForm(srv.URL+"/token", url.Values{"client_secret": {secret}, "code": {code}, "grant_type": {"authorization_code"}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	// Caller still gets the untouched body.
	if !strings.Contains(string(body), access) {
		t.Fatalf("response body was altered: %s", body)
	}
	log := out.String()
	for _, s := range []string{secret, code, access, refresh} {
		if strings.Contains(log, s) {
			t.Errorf("log leaks %q:\n%s", s, log)
		}
	}
	for _, want := range []string{"POST", "200 OK", "X-OAuth-Scopes", "grant_type=authorization_code", `"scope": "read:user"`} {
		if !strings.Contains(log, want) {
			t.Errorf("log missing %q:\n%s", want, log)
		}
	}
}

func TestTransportRedactsBearer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	var out bytes.Buffer
	hc := NewClient(narrate.New(&out))
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/user", nil)
	req.Header.Set("Authorization", "Bearer gho_supersecretbearertoken12345")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if strings.Contains(out.String(), "supersecret") {
		t.Fatalf("bearer token leaked:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Bearer gho_supe") {
		t.Fatalf("expected redacted bearer prefix:\n%s", out.String())
	}
}
