package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var buildVersion, buildCommit, buildDate string

// SetVersion is called from main() to inject ldflags build metadata.
func SetVersion(version, commit, date string) {
	buildVersion = version
	buildCommit = commit
	buildDate = date
}

var (
	flagOutput    string
	flagVerbose   bool
	flagLLMKey    string
	flagGroqKeys  string
	flagMaxIter   int
	flagScope     string
	flagRateLimit float64
)

var rootCmd = &cobra.Command{
	Use:   "vantage",
	Short: "VANTAGE — Vulnerability Analysis & Network Threat Assessment with Guided Exploitation",
	Long: `VANTAGE is an attack surface analysis agent that combines deterministic probing
with LLM-powered reasoning (DeepSeek-R1 via Groq) to identify, chain, and report
exploitable surfaces.

Authorized use only. Always obtain written permission before scanning any target.`,
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		printBanner()
	},
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&flagOutput, "output", "o", "./sessions", "output directory for session data")
	rootCmd.PersistentFlags().BoolVarP(&flagVerbose, "verbose", "v", false, "enable verbose logging")
	rootCmd.PersistentFlags().StringVar(&flagLLMKey, "llm-key", "", "single Groq API key (legacy; prefer --groq-keys)")
	rootCmd.PersistentFlags().StringVar(&flagGroqKeys, "groq-keys", "", "comma-separated Groq API keys (overrides env)")
	rootCmd.PersistentFlags().IntVar(&flagMaxIter, "max-iter", 50, "maximum reasoning loop iterations")
	rootCmd.PersistentFlags().StringVar(&flagScope, "scope", "", "allowed domain/CIDR scope for requests")
	rootCmd.PersistentFlags().Float64Var(&flagRateLimit, "rate-limit", 0, "max requests per second across all probes (0 = unlimited)")
}

func printBanner() {
	ver := buildVersion
	if ver == "" {
		ver = "dev"
	}
	fmt.Print(`
██╗   ██╗ █████╗ ███╗   ██╗████████╗ █████╗  ██████╗ ███████╗
██║   ██║██╔══██╗████╗  ██║╚══██╔══╝██╔══██╗██╔════╝ ██╔════╝
██║   ██║███████║██╔██╗ ██║   ██║   ███████║██║  ███╗█████╗
╚██╗ ██╔╝██╔══██║██║╚██╗██║   ██║   ██╔══██║██║   ██║██╔══╝
 ╚████╔╝ ██║  ██║██║ ╚████║   ██║   ██║  ██║╚██████╔╝███████╗
  ╚═══╝  ╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚══════╝
`)
	fmt.Printf("Vulnerability Analysis & Network Threat Assessment with Guided Exploitation\n")
	fmt.Printf("Version %s  |  AUTHORIZED USE ONLY — obtain written permission before scanning.\n\n", ver)
}
