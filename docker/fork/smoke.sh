#!/usr/bin/env bash
# Start the image with a fake provider, sign in with a browser, then start the
# stock image with the same database. Meant for CI, it uses the host network.
#
# usage: smoke.sh IMAGE BASE_IMAGE
set -euo pipefail

image=$1 base=$2
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
issuer_port=9999
name=frigate-smoke

finish() {
    local status=$?
    if [ $status -ne 0 ]; then
        docker logs "$name" 2>&1 | tail -n 200 || true
    fi
    docker rm -f "$name" > /dev/null 2>&1 || true
    sudo rm -rf "$work"
    exit $status
}
trap finish EXIT

write_config() { # with|without [redirect_uri]
    {
        echo "mqtt: {enabled: false}"
        # nginx turns http redirects into https with TLS, but the fake provider
        # has only http
        echo "tls: {enabled: false}"
        echo "cameras: {}"
        if [ "$1" = with ]; then
            cat << EOF
auth:
  oidc:
    enabled: true
    issuer: http://127.0.0.1:${issuer_port}/oauth2/frigate
    client_id: frigate
    display_name: Example ID
    role_map: {cameras: viewer}
EOF
            [ -z "${2:-}" ] || echo "    redirect_uri: $2"
        fi
    } | sudo tee "$work/config/config.yml" > /dev/null
}

start() { # image [docker options]
    local run=$1
    shift
    docker rm -f "$name" > /dev/null 2>&1 || true
    docker run -d --name "$name" --network host --shm-size 256m \
        -v "$work/config:/config" \
        -v "$here/../../frigate/test/fake_oidc_provider.py:/fake/provider.py:ro" \
        -e "FRIGATE_OIDC_CLIENT_SECRET=test secret+/:%" \
        "$@" "$run" > /dev/null
    for _ in $(seq 90); do
        if curl -fsS http://127.0.0.1:5000/api/version 2> /dev/null; then
            echo
            return
        fi
        sleep 2
    done
    echo "the API does not answer"
    return 1
}

start_provider() {
    docker exec -d "$name" python3 /fake/provider.py "$issuer_port"
    curl -fsS -o /dev/null --retry 20 --retry-delay 1 --retry-connrefused \
        "http://127.0.0.1:${issuer_port}/oauth2/frigate/keys"
}

mkdir "$work/config"

write_config with
start "$image"
password=$(docker logs "$name" 2>&1 | grep -oP 'Password: \K[0-9a-f]{32}' | head -n 1)
start_provider
node "$here/smoke.mjs" http://127.0.0.1:8971 "$password" "http://127.0.0.1:${issuer_port}/claims"
if docker logs "$name" 2>&1 | grep -F -e "test secret" -e "code=code-"; then
    echo "a secret or code is in the log"
    exit 1
fi

echo "with a base path"
write_config with http://127.0.0.1:8971/nvr/api/oidc/callback
start "$image" -e FRIGATE_BASE_PATH=/nvr
start_provider
node "$here/smoke.mjs" http://127.0.0.1:8971/nvr "$password" "http://127.0.0.1:${issuer_port}/claims"

echo "back to the stock image with the same database"
write_config without
start "$base"
login() {
    curl -sS -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
        -d "{\"user\": \"$1\", \"password\": \"$2\"}" http://127.0.0.1:8971/api/login
}
curl -fsS http://127.0.0.1:5000/api/users | tee "$work/users"
echo
grep -q '"alice"' "$work/users"
[ "$(login admin "$password")" = 200 ]
[ "$(login alice "")" = 401 ]
[ "$(login alice "$(printf 'a%.0s' {1..12})")" = 401 ]
if docker logs "$name" 2>&1 | grep -q "safe mode"; then
    echo "the stock image started in safe mode"
    exit 1
fi
echo "the stock image works with the same database"
