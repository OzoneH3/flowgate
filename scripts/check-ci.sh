#!/bin/bash
# Ordinary-user checks for a clean Linux checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $(id -u) == 0 ]]; then
  echo 'Run make ci as an ordinary user for the Unix peer credential tests.' >&2
  exit 1
fi
. scripts/go-env.sh
export GOTELEMETRY=off GOENV=off GOWORK=off PYTHONDONTWRITEBYTECODE=1
export npm_config_cache="$PWD/build/npm-cache" XDG_CACHE_HOME="$PWD/build/cache"

mkdir -p .workspace/tmp build/ci
{
  git rev-parse HEAD
  python3 --version
  go version
  cc --version
  node --version
  npm --version
} > build/ci/toolchain.txt
cat build/ci/toolchain.txt

make check
go test -count=1 ./internal/readiness ./internal/store ./internal/policy
go test -count=1 ./cmd/flowgate -run '^TestRuleImportDiscardsReadOnlyScopeMetadata$'
go test -count=1 ./internal/daemon -run '^Test(ObservedCreationAuthorizationAndPersistence|ObservedPreviewSnapshotEligibility|ProcessBlockIndeterminateAdmission)$'
go test -count=1 ./internal/udpaccount -run '^Test(TracingSkipDiagnosticsDoNotManufactureUsage|FinalSnapshotsConsumeOnceAndBounded)$'
go test -count=1 ./internal/hostfirewall -run '^Test(MatchEstablishedTCPRequiresUnambiguousDirection|RuntimeAudit.*)$'
go test -count=1 ./internal/identity -run '^TestOwnerHelperOutputBound$'
go test -count=1 ./internal/accounting -run '^TestRawUDP'
go test -count=1 ./internal/tui

# Build today's source with a clean dependency tree. Many desktop fixtures
# expect a sibling .workspace directory for their transient Unix sockets.
stage=$(mktemp -d build/e.XXXXXX)
trap 'rm -rf -- "$stage"' EXIT
mkdir "$stage/.workspace"
tar --exclude=electron/node_modules --exclude=electron/dist -cf - electron | tar -C "$stage" -xf -
(
  cd "$stage/electron"
  ELECTRON_SKIP_BINARY_DOWNLOAD=1 npm ci --no-audit
  npm run build
  npm test
)
npm --prefix electron audit --json > build/ci/npm-audit.json
