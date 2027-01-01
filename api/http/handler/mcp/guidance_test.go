package mcp

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeClock struct{ at time.Time }

func (c *fakeClock) now() time.Time          { return c.at }
func (c *fakeClock) advance(d time.Duration) { c.at = c.at.Add(d) }

func TestGuidanceGate(t *testing.T) {
	t.Parallel()

	const ttl = 30 * time.Minute

	newGate := func() (*guidanceGate, *fakeClock) {
		clock := &fakeClock{at: time.Unix(1_000_000, 0)}

		return newGuidanceGate(clock.now), clock
	}

	t.Run("first call is bounced, the retry is admitted", func(t *testing.T) {
		t.Parallel()

		gate, _ := newGate()

		assert.False(t, gate.admit("alice", "StackList", ttl))
		assert.True(t, gate.admit("alice", "StackList", ttl))
		assert.True(t, gate.admit("alice", "EndpointList", ttl))
	})

	t.Run("asking for the guide is never bounced and marks the caller", func(t *testing.T) {
		t.Parallel()

		gate, _ := newGate()

		assert.True(t, gate.admit("alice", guidanceToolName, ttl))
		assert.True(t, gate.admit("alice", "StackList", ttl))
	})

	t.Run("callers are told apart", func(t *testing.T) {
		t.Parallel()

		gate, _ := newGate()

		assert.False(t, gate.admit("alice", "StackList", ttl))
		assert.False(t, gate.admit("bob", "StackList", ttl))
		assert.True(t, gate.admit("alice", "StackList", ttl))
		assert.True(t, gate.admit("bob", "StackList", ttl))
	})

	t.Run("an idle caller gets the guide again", func(t *testing.T) {
		t.Parallel()

		gate, clock := newGate()

		assert.False(t, gate.admit("alice", "StackList", ttl))

		clock.advance(ttl)
		assert.False(t, gate.admit("alice", "StackList", ttl))
		assert.True(t, gate.admit("alice", "StackList", ttl))
	})

	t.Run("the window slides with every admitted call", func(t *testing.T) {
		t.Parallel()

		gate, clock := newGate()

		assert.False(t, gate.admit("alice", "StackList", ttl))

		// A long task that never pauses for a whole window is not interrupted.
		for range 10 {
			clock.advance(ttl - time.Second)
			assert.True(t, gate.admit("alice", "StackList", ttl))
		}

		clock.advance(ttl - time.Second)
		assert.True(t, gate.admit("alice", guidanceToolName, ttl))

		clock.advance(ttl - time.Second)
		assert.True(t, gate.admit("alice", "StackList", ttl))
	})

	t.Run("expired callers are pruned on a bounce", func(t *testing.T) {
		t.Parallel()

		gate, clock := newGate()

		for _, caller := range []string{"a", "b", "c"} {
			gate.admit(caller, "StackList", defaultGuidanceTTL)
		}

		clock.advance(ttl / 2)
		gate.admit("recent", "StackList", defaultGuidanceTTL)

		clock.advance(ttl / 2)
		gate.admit("new", "StackList", defaultGuidanceTTL)

		assert.Len(t, gate.lastSeen, 2)
		assert.Contains(t, gate.lastSeen, "recent")
		assert.Contains(t, gate.lastSeen, "new")
	})

	assert.Equal(t, 1800*time.Second, defaultGuidanceTTL)
}

func TestGuide(t *testing.T) {
	t.Parallel()

	// The guide is the body of the skill file: no YAML front matter, and no
	// setting of the standalone server that does not exist here.
	require.True(t, strings.HasPrefix(guide, "# Portainer MCP hygiene"))
	assert.NotContains(t, guide, "PORTAINER_")
	assert.Greater(t, len(guide), 20_000)

	// It names no tool that does not exist here, and it carries the notice of
	// the work it is adapted from.
	for _, name := range []string{"snapshotInspect", "snapshotContainersList", "EndpointGetCharts", "AddonInstall", "containerImageStatus", "ServiceImageStatus"} {
		assert.NotContains(t, guide, name)
	}

	assert.Contains(t, guide, "Copyright (c) 2026 Portainer.io, used under the MIT License")
	assert.Contains(t, guide, "Redaction does **not** cover ConfigMap data")

	notice := tollNotice("StackList")
	assert.True(t, strings.HasPrefix(notice, "This Portainer MCP server delivers its operating guide before the first tool call of a conversation. `StackList` was NOT executed."))
	assert.Contains(t, notice, guide)
	assert.True(t, strings.HasSuffix(notice, "[End of guide. Now retry `StackList` with the same arguments.]"))

	assert.Less(t, len(serverInstructions), 2000, "clients truncate the instructions at about 2 KB")
	assert.Contains(t, serverInstructions, "`get_guidance`")
}

// Every select the guide and the tool descriptions show is one the endpoint
// accepts: the subset must not make the documentation wrong.
func TestGuide_selectExamplesAreSupported(t *testing.T) {
	t.Parallel()

	examples := regexp.MustCompile(`select="([^"]+)"`).FindAllStringSubmatch(guide, -1)
	require.Greater(t, len(examples), 10)

	for _, match := range examples {
		_, err := project(t.Context(), map[string]any{}, match[1], 2, true)
		require.NoError(t, err, match[1])
	}

	// The examples in the descriptions of the select argument and of the
	// proxy tools.
	proxies := proxyTools(true, true)
	descriptions := selectDescription + selectSubsetHelp + proxies[0].Description + proxies[1].Description

	for _, expression := range []string{
		"[].{id:Id,name:Name,type:Type}",
		"{kind:Kind,name:metadata.name,phase:status.phase}",
		"items[?status.phase!='Running'].metadata.name",
		"[].{id:Id,name:Names[0],state:State,image:Image}",
		"items[].{name:metadata.name,ns:metadata.namespace,phase:status.phase,node:spec.nodeName}",
		"[].{id:Id,name:Name}",
		"items[?status.phase=='Running'].metadata.name",
		"sort_by(@, &Name)[0:5].Name",
	} {
		require.Contains(t, descriptions, expression)

		// Whether the data fits is not the point here: the expression must
		// be one that is evaluated at all.
		if _, err := project(t.Context(), map[string]any{}, expression, 2, true); err != nil {
			require.NotContains(t, err.Error(), "not supported as written", expression)
			require.Contains(t, err.Error(), "invalid argument type", expression)
		}
	}

	for _, expression := range []string{"[].{id:Id,name:Name}", "items[?status.phase=='Running'].metadata.name", "sort_by(@, &Name)[0:5].Name"} {
		if _, err := project(t.Context(), []any{}, expression, 2, true); err != nil {
			require.NotContains(t, err.Error(), "not supported as written", expression)
			require.Contains(t, err.Error(), "invalid argument type", expression)
		}
	}

	// A multi-select on the result of another one is outside the subset.
	_, err := project(t.Context(), []any{}, "[].{id: Id, m: metadata} | [].{id: id, name: m.name}", 2, true)
	require.ErrorContains(t, err, "`select` is not supported as written")
}
