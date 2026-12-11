#!/usr/bin/env sh
set -eu

# Build upstream nginx with the Rack Proof custom C content handler module.
# Uses mise's source archive and cc/make (no PCRE, zlib, or OpenSSL required).

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT_DIR="$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)"

NGINX_VERSION="$(mise current github:nginx/nginx)"
OUT_BIN="${1:-$ROOT_DIR/tmp/probes/nginx-probe}"
BUILD_ROOT="${NGINX_BUILD_ROOT:-$ROOT_DIR/tmp/probes/nginx-build}"
SRC_DIR="$BUILD_ROOT/nginx-$NGINX_VERSION"

mkdir -p "$(dirname "$OUT_BIN")" "$BUILD_ROOT"

if [ ! -d "$SRC_DIR" ]; then
  cp -R "$(mise where github:nginx/nginx)" "$SRC_DIR"
fi

cd "$SRC_DIR"

if [ ! -f objs/Makefile ]; then
  ./configure \
    --prefix="$BUILD_ROOT/runtime" \
    --without-http_rewrite_module \
    --without-http_gzip_module \
    --without-http_ssi_module \
    --without-http_userid_module \
    --without-http_access_module \
    --without-http_auth_basic_module \
    --without-http_mirror_module \
    --without-http_autoindex_module \
    --without-http_geo_module \
    --without-http_map_module \
    --without-http_split_clients_module \
    --without-http_referer_module \
    --without-http_proxy_module \
    --without-http_fastcgi_module \
    --without-http_uwsgi_module \
    --without-http_scgi_module \
    --without-http_grpc_module \
    --without-http_memcached_module \
    --without-http_limit_conn_module \
    --without-http_limit_req_module \
    --without-http_empty_gif_module \
    --without-http_browser_module \
    --without-http_upstream_hash_module \
    --without-http_upstream_ip_hash_module \
    --without-http_upstream_least_conn_module \
    --without-http_upstream_random_module \
    --without-http_upstream_keepalive_module \
    --without-http_upstream_zone_module \
    --add-module="$SCRIPT_DIR"
fi

JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null || echo 4)"
make -j"$JOBS"

cp objs/nginx "$OUT_BIN.tmp.$$"
chmod 755 "$OUT_BIN.tmp.$$"
mv "$OUT_BIN.tmp.$$" "$OUT_BIN"
