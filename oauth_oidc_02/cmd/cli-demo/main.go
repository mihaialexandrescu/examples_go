package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"time"

	"github.com/joho/godotenv"

	"github.com/mihaialexandrescu/examples_go/oauth_oidc_02/httplog"
	"github.com/mihaialexandrescu/examples_go/oauth_oidc_02/provider/github"
	"github.com/mihaialexandrescu/examples_go/oauth_oidc_02/scenario"
)

type cliDemoRunner interface {
	Run(ctx context.Context) error
}

func run(ctx context.Context, args []string, stdout, _ io.Writer) error {
	ctx, cancel := signal.NotifyContext(ctx, os.Interrupt)
	defer cancel()

	fs := flag.NewFlagSet("cli-demo", flag.ContinueOnError)
	var scenarioCode int
	fs.IntVar(&scenarioCode, "scenario-code", 0, "Scenario code to run")
	// var showSecrets bool
	// fs.BoolVar(&showSecrets, "show-secrets", false, "Show secrets")
	var timeout time.Duration
	fs.DurationVar(&timeout, "timeout", 60*time.Second, "Timeout for the scenario")
	var noBrowser bool
	fs.BoolVar(&noBrowser, "no-browser", false, "Print the URL instead of opening a browser")

	if err := fs.Parse(args); err != nil {
		return err
	}

	logger := slog.New(slog.NewTextHandler(stdout, nil))
	logger.Info("starting cli demo", slog.Int("scenario-code", scenarioCode), slog.Duration("timeout", timeout), slog.Bool("no-browser", noBrowser))
	// if showSecrets {
	// 	logger.Warn("-show-secrets is on: live tokens will be displayed. Do not share this output!")
	// }

	err := godotenv.Load()
	if err != nil {
		return fmt.Errorf("failed to load .env file: %w", err)
	}

	hc := httplog.NewClient(timeout, logger)

	var runner cliDemoRunner

	switch scenarioCode {
	case scenario.HelpCode:
		fmt.Println(scenario.HelpMessage())
		return nil
	case scenario.Github01Code:
		runner = scenario.NewGithub01Scenario(mustEnv("GITHUB_CLIENT_ID"), github.DefaultAPIBase, hc, logger)
	case scenario.Github02Code:
		runner = scenario.NewGithub02Scenario(mustEnv("GITHUB_CLIENT_ID"), mustEnv("GITHUB_CLIENT_SECRET"),
			github.DefaultAPIBase, hc, logger,
			&scenario.Github02Options{
				NoBrowser: noBrowser,
				Timeout:   timeout,
			})
	case scenario.Google01Code:
		runner = scenario.NewGoogle01Scenario(mustEnv("GOOGLE_CLIENT_ID"), mustEnv("GOOGLE_CLIENT_SECRET"), hc, logger,
			&scenario.Google01Options{
				NoBrowser: noBrowser,
				Timeout:   timeout,
			})
	default:
		return fmt.Errorf("unknown scenario code: %d", scenarioCode)
	}

	runCtx, runCancel := context.WithTimeout(ctx, timeout)
	defer runCancel()
	return runner.Run(runCtx)
}

func main() {
	ctx := context.Background()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "%s\n", err)
		os.Exit(100)
	}
}

func mustEnv(k string) string {
	v := os.Getenv(k)
	if v == "" {
		fmt.Fprintf(os.Stderr, "%s is not set.\n", k)
		os.Exit(2)
	}
	return v
}
