#!/bin/bash
# Generates the fixture certificates used by certs.test.mjs in $1.
set -e
cd "$1"
openssl req -x509 -newkey rsa:2048 -keyout ca.key -out ca.crt -days 2 -nodes -subj "/CN=Test Root CA" 2>/dev/null
# valid leaf for example.com
openssl req -newkey rsa:2048 -keyout leaf.key -out leaf.csr -nodes -subj "/CN=example.com" 2>/dev/null
printf "subjectAltName=DNS:example.com,DNS:www.example.com\n" > leaf.ext
openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out leaf.crt -days 2 -extfile leaf.ext 2>/dev/null
# wrong-host leaf
openssl req -newkey rsa:2048 -keyout wrong.key -out wrong.csr -nodes -subj "/CN=other-host.net" 2>/dev/null
printf "subjectAltName=DNS:other-host.net\n" > wrong.ext
openssl x509 -req -in wrong.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out wrong.crt -days 2 -extfile wrong.ext 2>/dev/null
# expired leaf (signed with explicit past dates via openssl ca)
openssl req -newkey rsa:2048 -keyout exp.key -out exp.csr -nodes -subj "/CN=example.com" 2>/dev/null
mkdir -p cadb && touch cadb/index.txt && echo 1000 > cadb/serial
cat > ca.cnf <<CNF
[ca]
default_ca = CA_default
[CA_default]
dir = ./cadb
database = \$dir/index.txt
new_certs_dir = \$dir
serial = \$dir/serial
certificate = ./ca.crt
private_key = ./ca.key
default_md = sha256
policy = pol
copy_extensions = copy
[v3ext]
subjectAltName = DNS:example.com,DNS:www.example.com
[pol]
commonName = supplied
countryName = optional
stateOrProvinceName = optional
organizationName = optional
organizationalUnitName = optional
emailAddress = optional
CNF
printf "subjectAltName=DNS:example.com,DNS:www.example.com\n" > exp.ext
openssl ca -batch -config ca.cnf -in exp.csr -out exp.crt -startdate 20200101000000Z -enddate 20210101000000Z -extfile exp.ext 2>/dev/null
# self-signed leaf
openssl req -x509 -newkey rsa:2048 -keyout self.key -out self.crt -days 2 -nodes -subj "/CN=example.com" -addext "subjectAltName=DNS:example.com" 2>/dev/null
