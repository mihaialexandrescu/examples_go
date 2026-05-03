package loopback

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestWait(t *testing.T) {
	for _, tc := range []struct {
		name, query string
		wantErr     bool
	}{
		{"ok", "?code=abc&state=s1", false},
		{"bad state", "?code=abc&state=evil", true},
		{"provider error", "?error=access_denied&state=s1", true},
		{"iss mismatch", "?code=abc&state=s1&iss=https://evil.example", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := Listen("/callback")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			go func() {
				resp, err := http.Get(srv.RedirectURL + tc.query)
				if err == nil {
					resp.Body.Close()
				}
			}()
			res, err := srv.Wait(ctx, "s1", "https://accounts.google.com")
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
			if !tc.wantErr && res.Code != "abc" {
				t.Fatalf("code=%q", res.Code)
			}
		})
	}
}
