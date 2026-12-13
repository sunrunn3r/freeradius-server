#!/bin/sh
#
#  Create a test CA, server and client certificates for the RADIUS/QUIC tests,
#  plus a client certificate from a second "rogue" CA, which the server must refuse.
#
#  Usage: ./make-certs.sh [dir]	(default: ./certs)
#
set -e
DIR=${1:-$(dirname "$0")/certs}
mkdir -p "$DIR"
cd "$DIR"

ec="-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"

openssl req -x509 $ec -keyout ca.key -out ca.pem -days 365 -subj "/CN=Test RADIUS QUIC CA" \
	-addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"

for n in server client; do
	openssl req $ec -keyout $n.key -out $n.csr -subj "/CN=$n.example"
	if [ $n = server ]; then eku=serverAuth; else eku=clientAuth; fi
	printf "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=$eku\nsubjectAltName=DNS:$n.example,IP:127.0.0.1\n" > $n.ext
	openssl x509 -req -in $n.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out $n.crt -days 365 -extfile $n.ext
done

openssl req -x509 $ec -keyout rogue-ca.key -out rogue-ca.pem -days 365 -subj "/CN=Rogue CA" \
	-addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign"
openssl req $ec -keyout rogue.key -out rogue.csr -subj "/CN=rogue"
openssl x509 -req -in rogue.csr -CA rogue-ca.pem -CAkey rogue-ca.key -CAcreateserial -out rogue.crt -days 365 -extfile client.ext

rm -f *.csr *.srl
