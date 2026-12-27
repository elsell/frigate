#!/usr/bin/env bash
# Compare the files of an image with this repository.
#
# usage: check-image.sh IMAGE BASE_IMAGE UPSTREAM_TAG
#
# 1. The base image has exactly the Python and nginx files of the upstream tag,
#    so replacing single files does not mix two releases.
# 2. Our image has exactly those of this commit, so nothing was forgotten.
set -euo pipefail

image=$1 base=$2 tag=$3
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

extract() { # image directory
    local container
    container=$(docker create "$1")
    mkdir -p "$2/nginx"
    docker cp -q "$container:/opt/frigate/frigate" "$2/frigate"
    docker cp -q "$container:/opt/frigate/migrations" "$2/migrations"
    docker cp -q "$container:/usr/local/nginx/conf" "$2/nginx/conf"
    docker cp -q "$container:/usr/local/nginx/templates" "$2/nginx/templates"
    docker cp -q "$container:/usr/local/nginx/get_nginx_settings.py" "$2/nginx/"
    docker rm "$container" > /dev/null
}

checkout() { # commit directory
    mkdir -p "$2/tree"
    git archive "$1" frigate migrations docker/main/rootfs/usr/local/nginx | tar -x -C "$2/tree"
    mv "$2/tree/frigate" "$2/tree/migrations" "$2/"
    mv "$2/tree/docker/main/rootfs/usr/local/nginx" "$2/nginx"
    rm -r "$2/tree"
}

compare() { # directory directory
    # version.py is written by the upstream build
    diff -r --brief -x __pycache__ -x version.py -x test "$1/frigate" "$2/frigate"
    diff -r --brief "$1/migrations" "$2/migrations" -x __pycache__
    # the nginx build brings more default files, only ours are compared
    (cd "$1/nginx" && find . -type f -print0) | while IFS= read -r -d '' file; do
        cmp "$1/nginx/$file" "$2/nginx/$file"
    done
}

checkout "$tag" "$work/tag"
checkout HEAD "$work/head"
extract "$base" "$work/base"
extract "$image" "$work/image"

echo "base image against $tag"
compare "$work/tag" "$work/base"
echo "our image against HEAD"
compare "$work/head" "$work/image"

echo "files of our image that differ from the base image:"
diff -r --brief -x __pycache__ "$work/base" "$work/image" || true
