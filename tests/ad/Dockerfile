# Active Directory domain example.com, made with Samba
FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends samba-ad-dc samba-ad-provision samba-dsdb-modules samba-vfs-modules winbind python3-setproctitle ldap-utils openssl \
 && rm -rf /var/lib/apt/lists/* /etc/samba/smb.conf
COPY start.sh /start.sh
