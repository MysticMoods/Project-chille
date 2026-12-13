#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "[*] Generating Safe Mock Test CA and Certificates..."

# 1. Create Root CA
openssl genrsa -out ca.key 2048 2>/dev/null
openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 -out ca.crt \
  -subj "/C=US/ST=Security/L=Lab/O=Project Chille/OU=QA Testing CA/CN=ChilleTestCA" 2>/dev/null

# 2. Create Server Key
openssl genrsa -out server.key 2048 2>/dev/null

# 3. Create CSR with SANs covering all test domains
cat << 'CONF' > san.cnf
[req]
default_bits = 2048
prompt = no
default_md = sha256
req_extensions = req_ext
distinguished_name = dn

[dn]
C = US
ST = Security
L = Lab
O = Project Chille
OU = Synthetic Adversary Server
CN = chille-test.internal

[req_ext]
subjectAltName = @alt_names

[alt_names]
DNS.1 = localhost
DNS.2 = *.internal
DNS.3 = *.mock
DNS.4 = *.chille-test
DNS.5 = c2-drop.internal
DNS.6 = driveby.c2-drop.internal
DNS.7 = traffic-router.cdn-edge.internal
DNS.8 = geo-gatekeeper.compliance-check.internal
DNS.9 = interstitial.reward-promo.internal
DNS.10 = credential-harvest.banking-fraud.internal
DNS.11 = claim-free-prize.internal
DNS.12 = exploit-lab.internal
DNS.13 = secure-documents-portal.internal
DNS.14 = cloudflare-challenge.internal
DNS.15 = smish-campaign.internal
DNS.16 = ad-click.adnet.internal
IP.1 = 127.0.0.1
IP.2 = 10.0.0.1
CONF

openssl req -new -key server.key -out server.csr -config san.cnf 2>/dev/null

# 4. Sign Server Certificate with CA
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 3650 -sha256 -extfile san.cnf -extensions req_ext 2>/dev/null

rm -f server.csr san.cnf ca.srl

echo "[+] TLS Certificates successfully generated in $SCRIPT_DIR:"
ls -la "$SCRIPT_DIR"
