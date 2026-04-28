#!/bin/sh
set -e

MODE="${1:-oidc}"
shift || true

# Build base args - data lives in the mounted volume
ARGS="--db /app/data/data.db --dash-host 0.0.0.0"

# In-container Cloudflare Quick Tunnel (requires cloudflared in the image; needs outbound HTTPS).
# Default is off (same as local runs without --cloudflared). Set MASSO_CLOUDFLARED=1 to enable.
cf="${MASSO_CLOUDFLARED:-0}"
if [ "$cf" != "0" ] && [ "$cf" != "false" ] && [ "$cf" != "False" ]; then
  ARGS="$ARGS --cloudflared"
fi

# Append any extra args passed to the container
exec ./masso "$MODE" $ARGS "$@"
