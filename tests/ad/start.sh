#!/bin/sh
# Domain example.com (EXAMPLE), controller dc1.example.com. $1: password of the administrator
set -e
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=dc1.example.com -addext subjectAltName=DNS:dc1.example.com,DNS:example.com -keyout /tmp/dc.key -out /tmp/dc.crt 2>/dev/null
chmod 600 /tmp/dc.key
samba-tool domain provision --realm=EXAMPLE.COM --domain=EXAMPLE --server-role=dc --dns-backend=NONE --host-name=dc1 --adminpass="$1" \
  --option='posix:eadb=/var/lib/samba/private/eadb.tdb' --option='tls enabled=yes' --option='tls certfile=/tmp/dc.crt' --option='tls keyfile=/tmp/dc.key' --option='tls cafile=' >/tmp/provision.log 2>&1 || { tail -5 /tmp/provision.log; exit 1; }
exec samba -F --no-process-group --debug-stdout
