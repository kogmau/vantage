package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/user/vantage/core"
	"github.com/user/vantage/report"
)

var reportCmd = &cobra.Command{
	Use:   "report <target>",
	Short: "Regenerate HTML report from a saved session",
	Long:  `Loads an existing session for the target and writes a fresh report.html.`,
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		target := args[0]

		sess, err := core.NewSession(target, flagOutput, true /* resume */)
		if err != nil {
			return fmt.Errorf("session load failed: %w", err)
		}

		path, err := report.Build(sess)
		if err != nil {
			return fmt.Errorf("report generation failed: %w", err)
		}

		fmt.Printf("[+] Report written: %s\n", path)
		return nil
	},
}

func init() {
	rootCmd.AddCommand(reportCmd)
}
