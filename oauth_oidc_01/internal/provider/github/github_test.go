package github

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/oauth2"

	"authdemo/internal/narrate"
)

func fakeAPI(t *testing.T, emails any) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /user", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gho_test" {
			http.Error(w, "bad creds", http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"id": 583231, "login": "octocat", "name": "The Octocat", "email": nil,
			"avatar_url": "https://avatars.githubusercontent.com/u/583231",
		})
	})
	mux.HandleFunc("GET /user/emails", func(w http.ResponseWriter, r *http.Request) {
		if emails == nil {
			http.Error(w, "needs user:email", http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(emails)
	})
	return httptest.NewServer(mux)
}

func TestIdentify(t *testing.T) {
	for _, tc := range []struct {
		name         string
		emails       any
		wantEmail    string
		wantVerified bool
	}{
		{
			name: "picks primary verified",
			emails: []map[string]any{
				{"email": "old@example.com", "primary": false, "verified": true},
				{"email": "octocat@example.com", "primary": true, "verified": true},
			},
			wantEmail: "octocat@example.com", wantVerified: true,
		},
		{
			name:   "ignores unverified primary",
			emails: []map[string]any{{"email": "x@example.com", "primary": true, "verified": false}},
		},
		{name: "missing scope is not fatal", emails: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := fakeAPI(t, tc.emails)
			defer api.Close()

			p := New("cid", "secret", narrate.New(&bytes.Buffer{}))
			p.APIBase = api.URL

			id, err := p.Identify(context.Background(), &oauth2.Token{AccessToken: "gho_test", TokenType: "bearer"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if id.Subject != "583231" || id.Username != "octocat" {
				t.Fatalf("subject/username: %+v", id)
			}
			if id.Email != tc.wantEmail || id.EmailVerified != tc.wantVerified {
				t.Fatalf("email=%q verified=%v, want %q %v", id.Email, id.EmailVerified, tc.wantEmail, tc.wantVerified)
			}
		})
	}
}
