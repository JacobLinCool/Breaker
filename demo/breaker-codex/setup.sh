#!/bin/sh
set -eu

demo_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
state_dir="$demo_dir/state"

if [ -d "$state_dir" ]; then
    rm -rf "$state_dir"
fi

mkdir -p "$state_dir/project"
git -C "$state_dir/project" init -q

breaker --home "$state_dir/alice" init >/dev/null
breaker --home "$state_dir/bob" init >/dev/null

bob_key=$(breaker --home "$state_dir/bob" identity)
breaker --home "$state_dir/alice" partner add "$bob_key" --name bob >/dev/null
breaker --home "$state_dir/alice" policy set --base-turns 1 --max-schedule 2 >/dev/null
breaker --home "$state_dir/alice" consume >/dev/null
breaker --home "$state_dir/alice" install codex >/dev/null

printf 'Demo state ready at %s\n' "$state_dir"
