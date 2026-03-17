package main

import "github.com/user/vantage/cmd"

// Build-time variables injected via -ldflags.
// Example: go build -ldflags "-X main.version=v1.0.0 -X main.commit=abc1234 -X main.date=2026-03-17"
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	cmd.SetVersion(version, commit, date)
	cmd.Execute()
}
