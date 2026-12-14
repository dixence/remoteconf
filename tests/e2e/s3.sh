#!/bin/bash
# Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
# SPDX-License-Identifier: MPL-2.0

# Starts RustFS in Docker for tests/it/s3_e2e.rs, or stops it: `tests/e2e/s3.sh start|stop`.
# One bucket `remoteconf`, versioned, with the lifecycle rules the test reads back. The data lives in a
# tmpfs, gone with the container on stop. Local test credentials only.
set -euo pipefail

name=remoteconf-e2e-s3
image=rustfs/rustfs:1.0.1@sha256:1803faef57627e2d9c2e7d89d655d712ddded5389040054987163043fecb6a3c
port=39500
access_key=remoteconf-e2e
secret_key=remoteconf-e2e-secret

case "${1:-}" in
  start) ;;
  stop)
    docker rm --force --volumes "$name" >/dev/null
    echo "stopped $name"
    exit 0
    ;;
  *)
    echo "usage: $0 start|stop" >&2
    exit 2
    ;;
esac

if docker container inspect "$name" >/dev/null 2>&1; then
  echo "$name already exists: $0 stop first" >&2
  exit 1
fi

docker run --detach --name "$name" \
  --publish "127.0.0.1:$port:9000" \
  --env "RUSTFS_ACCESS_KEY=$access_key" \
  --env "RUSTFS_SECRET_KEY=$secret_key" \
  --tmpfs /data:uid=10001,gid=10001 \
  "$image" >/dev/null

endpoint=http://127.0.0.1:$port
put() {
  curl -s -o /dev/null -w '%{http_code}' --aws-sigv4 aws:amz:us-east-1:s3 --user "$access_key:$secret_key" \
    -X PUT --data-binary "${2:-}" "$endpoint/$1"
}

# RustFS listens before it takes signed requests: the bucket is retried until it is made.
code=
for _ in $(seq 1 60); do
  code=$(put remoteconf) || true
  [ "$code" = 200 ] && break
  sleep 1
done
if [ "$code" != 200 ]; then
  echo "cannot create the bucket: HTTP $code; the log of $name:" >&2
  docker logs "$name" >&2
  exit 1
fi

code=$(put 'remoteconf?versioning' '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>')
[ "$code" = 200 ] || { echo "cannot enable versioning: HTTP $code" >&2; exit 1; }
lifecycle='<LifecycleConfiguration>'
lifecycle+='<Rule><ID>conf</ID><Filter><Prefix>e2e/</Prefix></Filter><Status>Enabled</Status><NoncurrentVersionExpiration><NoncurrentDays>30</NoncurrentDays><NewerNoncurrentVersions>3</NewerNoncurrentVersions></NoncurrentVersionExpiration></Rule>'
lifecycle+='<Rule><ID>elsewhere</ID><Filter><Prefix>elsewhere/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>7</Days></Expiration></Rule>'
lifecycle+='</LifecycleConfiguration>'
code=$(put 'remoteconf?lifecycle' "$lifecycle")
[ "$code" = 200 ] || { echo "cannot set the lifecycle: HTTP $code" >&2; exit 1; }

cat <<EOF
export REMOTECONF_E2E_ENDPOINT=$endpoint
export REMOTECONF_E2E_REGION=us-east-1
export REMOTECONF_E2E_BUCKET=remoteconf
export REMOTECONF_E2E_ACCESS_KEY_ID=$access_key
export REMOTECONF_E2E_SECRET_ACCESS_KEY=$secret_key
EOF
