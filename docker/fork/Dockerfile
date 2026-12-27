# syntax=docker/dockerfile:1
# The upstream image with only the files of this fork replaced. Frigate is
# Python, so there is nothing to compile except the web bundle.

# Another variant (-tensorrt, -rocm, ...) needs only another base image
ARG BASE_IMAGE=ghcr.io/blakeblackshear/frigate:0.18.4@sha256:8fb6d291e58e6ace8bf597a88090b54a4227f01f52573f3c7aec421e3de9821b
ARG NODE_IMAGE=node:20@sha256:8f693eaa7e0a8e71560c9a82b55fd54c2ae920a2ba5d2cde28bac7d1c01c9ba5

# The same steps as web-build in docker/main/Dockerfile, with a larger heap: the
# default of Node (2 GB here) is not enough for this bundle
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS web-build
WORKDIR /work
COPY web/ ./
# part of the locale URLs, a new value makes browsers load the new texts
ARG WEB_VERSION
RUN echo "VITE_GIT_COMMIT_HASH=${WEB_VERSION:?}" > .env \
    && npm ci --no-audit --no-fund \
    && NODE_OPTIONS=--max-old-space-size=6144 npm run build \
    && mv dist/BASE_PATH/monacoeditorwork/* dist/assets/ \
    && rm -rf dist/BASE_PATH

# Collect our files in a single layer. docker/fork/check-image.sh fails when a
# file changed in this fork is missing here.
FROM scratch AS rootfs
COPY docker/main/rootfs/usr/local/nginx/conf/nginx.conf /usr/local/nginx/conf/
COPY frigate/api/auth.py frigate/api/fastapi_app.py frigate/api/oidc.py frigate/api/oidc_client.py /opt/frigate/frigate/api/
COPY frigate/config/__init__.py frigate/config/auth.py frigate/config/oidc.py /opt/frigate/frigate/config/
COPY --from=web-build /work/dist/ /opt/frigate/web/

FROM ${BASE_IMAGE}
ARG VCS_REF
LABEL org.opencontainers.image.source="https://github.com/elsell/frigate" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.description="Unofficial build of Frigate with OpenID Connect sign-in"
# asset names contain hashes, so the old ones would stay
RUN rm -rf /opt/frigate/web
COPY --from=rootfs / /
