package scenario

import (
	"fmt"
	"strings"
)

const (
	HelpCode = iota
	Github01Code
	Github02Code
	Google01Code
)

var scenarioDescriptions = map[int]string{
	HelpCode:     "Show help",
	Github01Code: "Run Github OAuth2.0 Device Authorization Flow",
	Github02Code: "Run Github OAuth2.0 Authorization Code Flow with Proof Key for Code Exchange (PKCE)",
	Google01Code: "Run Google OIDC Authorization Code Flow with Proof Key for Code Exchange (PKCE)",
}

var helpMessage string

func init() {
	helpMessage = buildHelpMessage()
}

func buildHelpMessage() string {
	help := strings.Builder{}
	fmt.Fprintf(&help, "\nAvailable scenarios:\n")
	for code, desc := range scenarioDescriptions {
		fmt.Fprintf(&help, "%02d: %s\n", code, desc)
	}
	fmt.Fprintf(&help, "Use --scenario-code=<code> to run a scenario. Code 0 shows this help message.\n")
	return help.String()
}

func HelpMessage() string {
	return helpMessage
}

func CodeToDescription(code int) (string, error) {
	desc, ok := scenarioDescriptions[code]
	if !ok {
		return "", fmt.Errorf("unknown scenario code: %d", code)
	}
	return desc, nil
}
