// Package httplog provides an http.RoundTripper that logs every request the OAuth/OIDC libraries make on our behalf.
package httplog

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

// Fields whose values must never be printed in full.
// var sensitive = map[string]bool{
// 	"client_secret": true, "code": true, "code_verifier": true, "device_code": true,
// 	"access_token": true, "refresh_token": true, "id_token": true,
// }

// Response headers worth teaching about.
var interesting = []string{
	"Content-Type", "Cache-Control",
	"X-OAuth-Scopes", "X-Accepted-OAuth-Scopes", // GitHub: granted vs needed scopes
	"X-GitHub-Api-Version-Selected", "X-RateLimit-Remaining",
}

type Transport struct {
	Base   http.RoundTripper
	Logger *slog.Logger
}

func NewClient(timeout time.Duration, logger *slog.Logger) *http.Client {
	return &http.Client{Transport: &Transport{Base: http.DefaultTransport, Logger: logger}, Timeout: timeout}
}

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	var scheme, cred string
	if auth := req.Header.Get("Authorization"); auth != "" {
		scheme, cred, _ = strings.Cut(auth, " ")
	}

	var cpreq = new(http.Request)
	*cpreq = *req
	if req.Body != nil && req.GetBody != nil {
		if body, err := req.GetBody(); err == nil {
			raw, _ := io.ReadAll(body)
			unEscReqBody, err := t.unescapeBody(raw)
			if err != nil {
				return nil, err
			}
			cpreq.Body = io.NopCloser(bytes.NewReader(unEscReqBody))
		}
	}
	reqDump, _ := httputil.DumpRequest(cpreq, true)
	fmt.Printf("---\n### Dump request:\n%s\n\n", reqDump)
	t.Logger.Info("HTTP request", slog.String("method", req.Method), slog.String("url", req.URL.String()), slog.String("authorization", scheme+" "+cred))

	// Call the base transport to get the response.
	resp, err := t.Base.RoundTrip(req)
	if err != nil {
		return nil, err
	}

	// Buffer the body so we can print it AND hand it back to the caller.
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(raw))

	var cpresp = new(http.Response)
	*cpresp = *resp
	cpresp.Header = t.pickHeaders(resp.Header)
	unEscRespBody, err := t.unescapeBody(raw)
	if err != nil {
		return nil, err
	}
	cpresp.Body = io.NopCloser(bytes.NewReader(unEscRespBody)) // unescaped body
	respDump, _ := httputil.DumpResponse(cpresp, true)
	fmt.Printf("---\n### Dump response:\n%s\n\n", respDump)
	t.Logger.Info("HTTP response", slog.String("request-url", resp.Request.URL.String()), slog.String("status", resp.Status))

	return resp, nil
}

func (t *Transport) pickHeaders(headers http.Header) http.Header {
	out := http.Header{}
	for _, h := range interesting {
		if v := headers.Get(h); v != "" {
			out.Add(h, v)
		}
	}
	return out
}

func (t *Transport) unescapeBody(body []byte) ([]byte, error) {
	unEscBody, err := url.QueryUnescape(string(body))
	if err != nil {
		return nil, err
	}
	return []byte(unEscBody), nil
}
