#!/usr/bin/env bash
set -euo pipefail

source_commit="${SOURCE_COMMIT:-$GITHUB_SHA}"
[[ "$source_commit" =~ ^[a-f0-9]{40}$ ]]
docker build --platform linux/amd64 --tag home-perimeter:ci \
  --label "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
  --label "org.opencontainers.image.revision=$source_commit" .

docker run --detach --name home-perimeter-ci --network none --read-only \
  --cap-drop ALL --security-opt=no-new-privileges \
  --cpus 0.25 --memory 128m --pids-limit 32 home-perimeter:ci
trap 'docker rm -f home-perimeter-ci >/dev/null' EXIT

for attempt in {1..20}; do
  if docker exec home-perimeter-ci python -c '
import os
from urllib.request import urlopen

assert (os.getuid(), os.getgid()) == (10001, 10001)
for path in ("healthz", "readyz"):
    with urlopen("http://127.0.0.1:8080/" + path, timeout=2) as response:
        assert response.status == 200
'; then
    exit 0
  fi
  sleep 1
done

docker logs --tail 20 home-perimeter-ci
exit 1
