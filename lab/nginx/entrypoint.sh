#!/bin/sh
set -eu

CERT_DIR="/etc/nginx/certs"
mkdir -p "$CERT_DIR"

if [ ! -f "$CERT_DIR/lab.crt" ]; then
    apk add --no-cache openssl >/dev/null
    cat > /tmp/san.cnf <<'EOF'
[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_req
prompt = no

[req_distinguished_name]
CN = edge.lab.local

[v3_req]
subjectAltName = @alt_names

[alt_names]
DNS.1 = api.lab.local
DNS.2 = admin.lab.local
DNS.3 = *.dev.lab.local
IP.1 = 172.30.0.20
EOF
    openssl req -x509 -nodes -days 30 -newkey rsa:2048 \
        -keyout "$CERT_DIR/lab.key" \
        -out "$CERT_DIR/lab.crt" \
        -config /tmp/san.cnf \
        >/dev/null 2>&1
    rm -f /tmp/san.cnf
fi

exec nginx -g "daemon off;"
