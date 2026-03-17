// Package data embeds static assets used by VANTAGE modules.
package data

import _ "embed"

//go:embed cdn_ranges.json
var CDNRanges []byte

//go:embed waf_signatures.json
var WAFSignatures []byte

//go:embed waf_tamper_map.json
var WAFTamperMap []byte

//go:embed common_subdomains.txt
var CommonSubdomains []byte

//go:embed stealth_useragents.txt
var StealthUserAgents []byte

//go:embed profiles/sqli.json
var SQLiProfile []byte

//go:embed profiles/auth.json
var AuthProfile []byte

//go:embed profiles/headers.json
var HeadersProfile []byte
