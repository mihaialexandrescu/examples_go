// Package loopback runs the one-shot http://127.0.0.1:<random>/callback
// receiver described in RFC 8252 §7.3 (OAuth 2.0 for Native Apps).
package loopback

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"
)

type Result struct {
	Code  string
	Query url.Values // full callback query, for narration
}

type Server struct {
	ln          net.Listener
	RedirectURL string
	results     chan resultOrErr
}

type resultOrErr struct {
	res Result
	err error
}

// Listen binds to 127.0.0.1 on an OS-chosen port. Binding to 127.0.0.1
// (not 0.0.0.0, not "localhost") keeps other machines from reaching it and
// avoids DNS / IPv6 surprises.
func Listen(path string) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	return &Server{
		ln:          ln,
		RedirectURL: fmt.Sprintf("http://127.0.0.1:%d%s", port, path),
		results:     make(chan resultOrErr, 1),
	}, nil
}

// Wait serves exactly one callback, validates it, and shuts down.
// expectedIss is optional (RFC 9207 mix-up defence; Google sends `iss`).
func (s *Server) Wait(ctx context.Context, expectedState, expectedIss string) (Result, error) {
	cbURL, _ := url.Parse(s.RedirectURL)
	mux := http.NewServeMux()
	mux.HandleFunc(cbURL.Path, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		res, err := validate(q, expectedState, expectedIss)
		if err != nil {
			http.Error(w, "Login failed: "+err.Error(), http.StatusBadRequest)
		} else {
			fmt.Fprint(w, "<h1>Login complete</h1><p>You can close this tab and return to the terminal.</p>")
		}
		select { // first callback wins; later ones (reloads, attackers) are ignored
		case s.results <- resultOrErr{res, err}:
		default:
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(s.ln)
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.Shutdown(shutdownCtx)
	}()

	select {
	case r := <-s.results:
		return r.res, r.err
	case <-ctx.Done():
		return Result{}, fmt.Errorf("waiting for browser callback: %w", ctx.Err())
	}
}

func validate(q url.Values, expectedState, expectedIss string) (Result, error) {
	res := Result{Query: q}
	// 1. Provider-reported errors (user clicked "Cancel", bad scope, …).
	if e := q.Get("error"); e != "" {
		return res, fmt.Errorf("provider returned error=%q description=%q", e, q.Get("error_description"))
	}
	// 2. CSRF / login-CSRF defence: state must match what *we* generated.
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(expectedState)) != 1 {
		return res, errors.New("state mismatch: possible CSRF, refusing the code")
	}
	// 3. Mix-up attack defence, when the provider supports it.
	if expectedIss != "" && q.Has("iss") && q.Get("iss") != expectedIss {
		return res, fmt.Errorf("iss mismatch: got %q want %q", q.Get("iss"), expectedIss)
	}
	res.Code = q.Get("code")
	if res.Code == "" {
		return res, errors.New("callback had no code")
	}
	return res, nil
}
