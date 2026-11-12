#!/bin/sh
# Run a command, adding the build secret "ca" to the trusted certificates if there is one.
set -e
if [ -f /run/secrets/ca ]; then
    bundle=$(mktemp)
    trap 'rm -f "$bundle"' EXIT
    cat /etc/ssl/certs/ca-certificates.crt /run/secrets/ca > "$bundle"
    export SSL_CERT_FILE="$bundle" PIP_CERT="$bundle"
fi
"$@"
