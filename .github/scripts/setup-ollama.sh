#!/usr/bin/env bash
# Install a pinned, checksum-verified Ollama, start it, and pull one model.
# Usage: setup-ollama.sh MODEL     (expects RUNNER_TEMP and GITHUB_PATH, i.e. a GitHub Actions runner)
#
# Deliberately not `curl https://ollama.com/install.sh | sh`: that runs unverified code, and
# threatgate's own curl-pipe-shell rule would flag it.
set -euo pipefail

OLLAMA_VERSION="v0.40.25"
OLLAMA_SHA256="48dae470e2cf4a5d42d36dcf8a9364facef4bd277bf2a7a5e7518a9991d4ef99"  # ollama-linux-amd64.tar.zst
MODEL="${1:?usage: setup-ollama.sh MODEL}"

# Model names are passed to the CLI as one argument; still, refuse anything unexpected.
if [[ ! "$MODEL" =~ ^[A-Za-z0-9._/-]+(:[A-Za-z0-9._-]+)?$ ]]; then
  echo "::error::invalid model name: $MODEL"; exit 1
fi

dest="$RUNNER_TEMP/ollama"
archive="$RUNNER_TEMP/ollama.tar.zst"
curl -fsSL --retry 3 -o "$archive" \
  "https://github.com/ollama/ollama/releases/download/${OLLAMA_VERSION}/ollama-linux-amd64.tar.zst"
echo "${OLLAMA_SHA256}  ${archive}" | sha256sum -c -
mkdir -p "$dest"
tar --zstd -xf "$archive" -C "$dest"
rm -f "$archive"
echo "$dest/bin" >> "$GITHUB_PATH"

export OLLAMA_MODELS="${OLLAMA_MODELS:-$HOME/.ollama/models}"
nohup "$dest/bin/ollama" serve > "$RUNNER_TEMP/ollama.log" 2>&1 &
for _ in $(seq 1 60); do
  curl -sf http://127.0.0.1:11434/api/version > /dev/null && break
  sleep 1
done
curl -sf http://127.0.0.1:11434/api/version || { echo "::error::ollama did not start"; cat "$RUNNER_TEMP/ollama.log"; exit 1; }
echo

"$dest/bin/ollama" pull "$MODEL"
"$dest/bin/ollama" list
