#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."   # git config and the paths below are for this repository, wherever it is run from
git config core.hooksPath .githooks
chmod +x .githooks/pre-commit
echo "Pre-commit secret scan enabled (core.hooksPath=.githooks)"
