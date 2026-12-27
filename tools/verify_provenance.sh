#!/usr/bin/env bash
# Also used by the stable publisher, which must verify the original main run.
set -euo pipefail
cd "${RUNNER_TEMP:?}/verified-assets"
[[ ${GITHUB_SHA:?} =~ ^[0-9a-f]{40}$ ]]
sha256sum --check --strict SHA256SUMS
files=(SHA256SUMS process-anomaly-monitor-*.tar.gz process-anomaly-monitor-*.zip)
[[ ${#files[@]} == 4 ]]
for file in "${files[@]}"; do
  [[ -f "$file" && ! -L "$file" ]]
  # The attestations API can lag a successful write briefly.
  for delay in 1 3 6 12 0; do
    if gh attestation verify "$file" --repo "${GITHUB_REPOSITORY:?}" \
        --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/test.yml" \
        --source-ref refs/heads/main --source-digest "$GITHUB_SHA" \
        --deny-self-hosted-runners; then
      break
    fi
    (( delay > 0 )) || exit 1
    sleep "$delay"
  done
done
