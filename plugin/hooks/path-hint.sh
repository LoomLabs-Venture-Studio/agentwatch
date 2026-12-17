#!/bin/sh
# agentwatch plugin, SessionStart. The plugin's other hooks run `agentwatch
# hook; exit 0`, which does nothing when the agentwatch command is not on
# PATH. Say so, at most once a day (a marker in $CLAUDE_PLUGIN_DATA), as a
# systemMessage Claude Code shows the user. Always exit 0, print nothing else.
command -v agentwatch >/dev/null 2>&1 && exit 0
dir=${CLAUDE_PLUGIN_DATA:-}
[ -n "$dir" ] || exit 0
mkdir -p "$dir" 2>/dev/null || exit 0
marker="$dir/path-hint"
today=$(date +%Y-%m-%d 2>/dev/null) || exit 0
[ -n "$today" ] || exit 0
[ "$(cat "$marker" 2>/dev/null)" = "$today" ] && exit 0
printf '%s\n' "$today" 2>/dev/null >"$marker" || exit 0
printf '%s\n' '{"systemMessage": "agentwatch plugin: the agentwatch command is not on PATH, so its guard, loop breaker, spend caps and alerts are off. Install it with: pipx install agentwatch-monitor (then restart Claude Code). Shown once a day."}'
exit 0
