package mcp

import (
	_ "embed"
	"fmt"
	"sync"
	"time"
)

const (
	guidanceToolName = "get_guidance"

	// guidanceTTL is how long a caller may stay idle before the guide is
	// delivered again: the closest observable sign of a new conversation.
	guidanceTTL = 30 * time.Minute
)

//go:embed guide.md
var guide string

// serverInstructions is the short pointer sent as the MCP server instructions.
// Clients truncate instructions at about 2 KB, so the guide itself is served
// by get_guidance.
const serverInstructions = "Portainer MCP server. Its responses are large and several fields are easy " +
	"to misread (e.g. an edge environment's health comes from its heartbeat, " +
	"not its `Status` field), so working without guidance tends to produce " +
	"wrong answers and burned context. Call the `get_guidance` tool once at the " +
	"start of any Portainer task — before interpreting responses or planning " +
	"multi-step changes. It pays for itself immediately: it covers projecting " +
	"responses with `select`, where the heavy fields live, how to read results " +
	"correctly, and how to deploy / scale / delete safely.\n\n" +
	"Core practice regardless: always pass a JMESPath `select` to project large " +
	"responses, and verify mutations out-of-band — Portainer write calls often " +
	"return an empty body on success."

const guidanceToolDescription = "Operating guide for this Portainer MCP server: projecting responses " +
	"with `select`, where the heavy fields live, results that are easy to " +
	"misread (e.g. an edge environment's health comes from its heartbeat, " +
	"not its `Status` field; typed K8s tools use different field names than " +
	"the raw proxy), and how to deploy / scale / delete safely. Call it " +
	"once at the start of any Portainer task, before interpreting responses " +
	"or planning multi-step changes — it materially improves correctness " +
	"and saves context."

func guidanceTool() Tool {
	return Tool{
		Name:        guidanceToolName,
		Title:       "Operating guide",
		Description: guidanceToolDescription,
		// select is declared like on every other tool; the guide is not a
		// JSON document, so it has no effect here.
		InputSchema: selectOnlySchema,
		ReadOnly:    true,
		uncapped:    true,
		local: func() string {
			return guide
		},
	}
}

func tollNotice(tool string) string {
	return fmt.Sprintf("This Portainer MCP server delivers its operating guide "+
		"before the first tool call of a conversation. `%[1]s` was "+
		"NOT executed. Read the guide below, then retry "+
		"`%[1]s` with the same arguments — you won't be "+
		"interrupted again this conversation.\n\n"+
		"%[2]s\n\n"+
		"[End of guide. Now retry `%[1]s` with the same arguments.]", tool, guide)
}

// guidanceGate delivers the guide in-band, once per caller per idle window.
//
// It is a toll booth, not a lock: the first tool call of a caller whose
// window has lapsed is answered with the guide and a request to retry, and the
// caller is marked at once, so nothing has to be correlated across requests
// and nobody can be locked out. Callers are told apart by their credential,
// never by an MCP session, because clients mint a session per request.
type guidanceGate struct {
	mu       sync.Mutex
	ttl      time.Duration
	now      func() time.Time
	lastSeen map[string]time.Time
}

func newGuidanceGate(ttl time.Duration, now func() time.Time) *guidanceGate {
	return &guidanceGate{ttl: ttl, now: now, lastSeen: map[string]time.Time{}}
}

// admit reports whether the call may run. Every admitted call renews the
// caller's window; a call for the guide itself is always admitted.
func (g *guidanceGate) admit(caller, tool string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := g.now()
	last, seen := g.lastSeen[caller]

	if tool == guidanceToolName || (seen && now.Sub(last) < g.ttl) {
		g.lastSeen[caller] = now

		return true
	}

	// Only on this rare path: keeps the table to the callers of the last window.
	for key, at := range g.lastSeen {
		if now.Sub(at) >= g.ttl {
			delete(g.lastSeen, key)
		}
	}

	g.lastSeen[caller] = now

	return false
}
