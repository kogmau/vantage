package report

import (
	"fmt"
	"strings"

	"github.com/user/vantage/core"
)

// RenderAttackChainASCII renders the session's AttackChain as an indented
// ASCII tree suitable for embedding in HTML <pre> blocks or terminal output.
func RenderAttackChainASCII(nodes []core.ChainNode) string {
	if len(nodes) == 0 {
		return ""
	}

	// Build adjacency: parentID → []child.
	children := map[string][]core.ChainNode{}
	var roots []core.ChainNode
	nodeSet := map[string]struct{}{}
	for _, n := range nodes {
		nodeSet[n.ID] = struct{}{}
	}
	for _, n := range nodes {
		if n.ParentID == "" {
			roots = append(roots, n)
		} else if _, ok := nodeSet[n.ParentID]; ok {
			children[n.ParentID] = append(children[n.ParentID], n)
		} else {
			// parent not in chain — treat as root
			roots = append(roots, n)
		}
	}

	var sb strings.Builder
	var walk func(n core.ChainNode, prefix string, last bool)
	walk = func(n core.ChainNode, prefix string, last bool) {
		connector := "├── "
		childPrefix := prefix + "│   "
		if last {
			connector = "└── "
			childPrefix = prefix + "    "
		}
		status := "○"
		if n.Confirmed {
			status = "●"
		}
		ep := n.Endpoint
		if len(ep) > 55 {
			ep = ep[:54] + "…"
		}
		fmt.Fprintf(&sb, "%s%s[%s] %-26s  FVO=%.1f  %s\n",
			prefix, connector, status, n.Type, n.FVO, ep)
		kids := children[n.ID]
		for i, k := range kids {
			walk(k, childPrefix, i == len(kids)-1)
		}
	}

	for i, r := range roots {
		status := "○"
		if r.Confirmed {
			status = "●"
		}
		ep := r.Endpoint
		if len(ep) > 55 {
			ep = ep[:54] + "…"
		}
		fmt.Fprintf(&sb, "[%s] %-26s  FVO=%.1f  %s\n", status, r.Type, r.FVO, ep)
		kids := children[r.ID]
		for j, k := range kids {
			walk(k, "", j == len(kids)-1)
		}
		if i < len(roots)-1 {
			sb.WriteString("\n")
		}
	}

	return sb.String()
}

// RenderMermaidFlowchart renders the attack chain as a Mermaid flowchart LR
// diagram (suitable for embedding in Markdown or HTML with the mermaid.js library).
func RenderMermaidFlowchart(nodes []core.ChainNode) string {
	if len(nodes) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("flowchart LR\n")

	for _, n := range nodes {
		label := fmt.Sprintf("%s<br/>FVO %.1f", n.Type, n.FVO)
		shape := fmt.Sprintf("  %s[\"%s\"]", safeID(n.ID), label)
		if n.Confirmed {
			shape = fmt.Sprintf("  %s([\"%s\"])", safeID(n.ID), label)
		}
		sb.WriteString(shape + "\n")
	}

	for _, n := range nodes {
		if n.ParentID != "" {
			fmt.Fprintf(&sb, "  %s --> %s\n", safeID(n.ParentID), safeID(n.ID))
		}
	}

	return sb.String()
}

func safeID(id string) string {
	// Mermaid node IDs must be alphanumeric.
	return "n" + strings.ReplaceAll(id, "-", "")
}
