#!/bin/sh
set -eu

demo_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_dir=$(CDPATH= cd -- "$demo_dir/../.." && pwd)
state_dir="$demo_dir/state"
codex_dir=${CODEX_HOME:-"$HOME/.codex"}
profile_file="$codex_dir/breaker-demo.config.toml"

for command_name in breaker codex ffmpeg git sed vhs; do
    if ! command -v "$command_name" >/dev/null 2>&1; then
        printf 'required command not found: %s\n' "$command_name" >&2
        exit 127
    fi
done

if [ -e "$profile_file" ]; then
    printf 'refusing to overwrite existing Codex profile: %s\n' "$profile_file" >&2
    exit 1
fi

cleanup() {
    rm -f -- "$profile_file"
    rm -rf -- "$state_dir"
}

trap cleanup 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

"$demo_dir/setup.sh"
mkdir -p "$codex_dir"

hook_path="$state_dir/alice/adapters/codex/pre-prompt"
escaped_hook=$(printf '%s\n' "$hook_path" | sed 's/[&|]/\\&/g')
umask 077
sed "s|__BREAKER_DEMO_HOOK__|$escaped_hook|" \
    "$demo_dir/breaker-demo.config.toml" >"$profile_file"

cd "$repo_dir"
vhs "$demo_dir/demo.tape"
ffmpeg -y -loglevel error \
    -i "$demo_dir/breaker-codex-demo.mp4" \
    -filter_complex '[0:v]fps=6,scale=960:-1:flags=lanczos,split[frames][palette_source];[palette_source]palettegen=max_colors=64:stats_mode=diff[palette];[frames][palette]paletteuse=dither=bayer:bayer_scale=3:diff_mode=rectangle' \
    -loop 0 \
    "$demo_dir/breaker-codex-demo.gif"
