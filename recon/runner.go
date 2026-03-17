package recon

import (
	"fmt"

	"github.com/user/vantage/core"
)

// Runner orchestrates all recon sub-modules.
type Runner struct {
	sess    *core.Session
	verbose bool
	dryRun  bool
}

func NewRunner(sess *core.Session, verbose, dryRun bool) *Runner {
	return &Runner{sess: sess, verbose: verbose, dryRun: dryRun}
}

// Run executes all recon phases in order.
func (r *Runner) Run() error {
	// Step 0 — ZAP passive spider (optional; skipped silently if not installed)
	if !r.dryRun {
		if err := runZAP(r.sess, r.verbose); err != nil {
			fmt.Printf("  [!] ZAP error: %v\n", err)
		}
	}

	fmt.Println("  [1/3] Fingerprinting...")
	if err := runFingerprint(r.sess, r.verbose, r.dryRun); err != nil {
		fmt.Printf("  [!] Fingerprint error: %v\n", err)
	}

	fmt.Println("  [2/3] Crawling endpoints...")
	if err := runCrawler(r.sess, r.verbose, r.dryRun); err != nil {
		fmt.Printf("  [!] Crawler error: %v\n", err)
	}

	fmt.Println("  [3/3] OSINT (subdomains + wayback)...")
	if err := runOSINT(r.sess, r.verbose, r.dryRun); err != nil {
		fmt.Printf("  [!] OSINT error: %v\n", err)
	}

	fmt.Printf("\n  [+] Recon summary:\n")
	if r.sess.Fingerprint != nil {
		fmt.Printf("      Technologies: %d\n", len(r.sess.Fingerprint.Technologies))
		fmt.Printf("      Open ports:   %d\n", len(r.sess.Fingerprint.OpenPorts))
	}
	fmt.Printf("      Endpoints:    %d\n", len(r.sess.Endpoints))
	fmt.Printf("      ZAP alerts:   %d\n", len(r.sess.ZAPAlerts))
	if r.sess.OSINTData != nil {
		fmt.Printf("      Subdomains:   %d\n", len(r.sess.OSINTData.Subdomains))
		fmt.Printf("      Wayback URLs: %d\n", len(r.sess.OSINTData.WaybackURLs))
	}

	return nil
}
