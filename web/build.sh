#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
CARGO_PROFILE_RELEASE_DEBUG=false CARGO_PROFILE_RELEASE_STRIP=true cargo build --release --target wasm32-unknown-unknown -p sund-web
mkdir -p target/site
cp web/*.js web/*.html web/*.css target/site/
cp target/wasm32-unknown-unknown/release/sund_web.wasm target/site/
python3 web/standalone.py
