#!/usr/bin/env bash
set -euo pipefail
tag="$(git describe --tags --exact-match --match 'v[0-9]*' HEAD)"
exec git push origin "refs/tags/$tag"
