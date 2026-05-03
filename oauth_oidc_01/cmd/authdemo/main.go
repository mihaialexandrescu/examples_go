// Command authdemo walks through OAuth 2.0 / OpenID Connect login flows,
// narrating every step.
//
//	authdemo login    -provider github [-flow authcode|device] [-show-secrets] [-no-browser] [-quiet]
//	authdemo login    -provider google [-manual-verify]
//	authdemo discover https://accounts.google.com
//	authdemo decode   <jwt | ->
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"authdemo/internal/discovery"
	"authdemo/internal/flow"
	"authdemo/internal/httplog"
	"authdemo/internal/jwtinspect"
	"authdemo/internal/narrate"
	"authdemo/internal/provider"
	"authdemo/internal/provider/github"
	"authdemo/internal/provider/google"
)

const usageText = `usage:
  authdemo login    -provider github|google [flags]   log in, narrating every step
  authdemo discover <issuer-url>                      fetch and explain an OIDC discovery document
  authdemo decode   <jwt | ->                         decode a JWT (no verification); "-" reads stdin

run "authdemo login -h" for login flags`

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var err error
	switch os.Args[1] {
	case "login":
		err = login(ctx, os.Args[2:])
	case "discover":
		if len(os.Args) != 3 {
			usage()
		}
		n := narrate.New(os.Stdout)
		err = discovery.Run(ctx, n, httplog.NewClient(n), os.Args[2])
	case "decode":
		if len(os.Args) != 3 {
			usage()
		}
		err = decode(os.Args[2])
	case "-h", "--help", "help":
		fmt.Println(usageText)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "✗", err)
		os.Exit(1)
	}
}

func login(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	prov := fs.String("provider", "github", "github | google")
	kind := fs.String("flow", "authcode", "authcode | device (device: github only)")
	show := fs.Bool("show-secrets", false, "print tokens in full (demo machines only!)")
	noBrowser := fs.Bool("no-browser", false, "print the URL instead of opening a browser")
	quiet := fs.Bool("quiet", false, "hide the explanatory text")
	manual := fs.Bool("manual-verify", false, "google: also verify the ID token by hand with golang-jwt")
	timeout := fs.Duration("timeout", 5*time.Minute, "how long to wait for the browser callback")
	fs.Parse(args)

	n := narrate.New(os.Stdout)
	n.ShowSecrets, n.Teach = *show, !*quiet
	if *show {
		n.Warn("-show-secrets is on: live tokens will be printed. Don't share this output.")
	}
	hc := httplog.NewClient(n)

	var p provider.Provider
	switch *prov {
	case "github":
		p = github.New(mustEnv("GITHUB_CLIENT_ID"), os.Getenv("GITHUB_CLIENT_SECRET"), n)
	case "google":
		p = &google.Provider{
			ClientID: mustEnv("GOOGLE_CLIENT_ID"), ClientSecret: os.Getenv("GOOGLE_CLIENT_SECRET"),
			HTTP: hc, N: n, ManualVerify: *manual,
		}
	default:
		return fmt.Errorf("unknown provider %q", *prov)
	}

	var id *provider.Identity
	var err error
	switch *kind {
	case "authcode":
		id, err = flow.AuthCode(ctx, p, n, hc, flow.Options{NoBrowser: *noBrowser, Timeout: *timeout})
	case "device":
		if *prov != "github" {
			return fmt.Errorf("device flow is only wired up for github (Google needs a separate 'TVs and Limited Input' client)")
		}
		id, err = flow.Device(ctx, p, n, hc)
	default:
		return fmt.Errorf("unknown flow %q", *kind)
	}
	if err != nil {
		return err
	}

	n.Step("Logged in 🎉")
	n.KV("provider", id.Provider)
	n.KV("subject (stable id)", id.Subject)
	if id.Username != "" {
		n.KV("username", id.Username)
	}
	n.KV("name", id.Name)
	n.KV("email", fmt.Sprintf("%s (verified=%v)", id.Email, id.EmailVerified))
	n.KV("avatar", id.AvatarURL)
	return nil
}

func decode(arg string) error {
	raw := arg
	if arg == "-" {
		b, err := io.ReadAll(bufio.NewReader(os.Stdin))
		if err != nil {
			return err
		}
		raw = string(b)
	}
	jwtinspect.Print(narrate.New(os.Stdout), strings.TrimSpace(raw))
	return nil
}

func mustEnv(k string) string {
	v := os.Getenv(k)
	if v == "" {
		fmt.Fprintf(os.Stderr, "%s is not set (see README: \"Registering the apps\")\n", k)
		os.Exit(2)
	}
	return v
}

func usage() {
	fmt.Fprintln(os.Stderr, usageText)
	os.Exit(2)
}
