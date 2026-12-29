#!/usr/bin/env bash
# Generates a PKCS12 keystore holding a fresh RSA-2048 key pair for signing JWTs (RS256).
# The keystore must NOT be committed: *.p12, *.jks and *.pem are git-ignored.
#
# Usage: AUTH_KEYSTORE_PASSWORD='<strong password>' scripts/generate-keystore.sh [output.p12] [alias]
set -euo pipefail

OUT="${1:-./keystore/jwt-signing.p12}"
ALIAS="${2:-jwt-signing}"

if [[ -z "${AUTH_KEYSTORE_PASSWORD:-}" ]]; then
  echo "Set AUTH_KEYSTORE_PASSWORD (a strong, unique password) before running." >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT")"
keytool -genkeypair -alias "$ALIAS" -keyalg RSA -keysize 2048 -validity 365 \
  -dname "CN=springboot-jwt-authentication" \
  -storetype PKCS12 -keystore "$OUT" \
  -storepass "$AUTH_KEYSTORE_PASSWORD" -keypass "$AUTH_KEYSTORE_PASSWORD"

cat <<EOT
Created $OUT (alias: $ALIAS, valid 365 days - rotate before expiry).
Run the application with:
  AUTH_KEYSTORE_PATH=$OUT
  AUTH_KEYSTORE_PASSWORD=<the password you used>
  AUTH_PRIVATE_KEY_PASSWORD=<the same password: PKCS12 uses one password for store and key>
  AUTH_PRIVATE_KEY_ALIAS=$ALIAS
EOT
