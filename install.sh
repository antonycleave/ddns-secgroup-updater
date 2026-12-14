#!/bin/sh
# Install ddns-secgroup-updater, its systemd service/timer and a boilerplate
# config. Run as root.
#
# Files:
#   /etc/ddns-secgroup-updater/config.ini  settings, DNS groups, security groups (0644)
#   /etc/ddns-secgroup-updater/secret      application credential secret only (0600)
#
# The application credential can be supplied via environment variables
# (preferred over arguments, which would show up in `ps`):
#
#   sudo OS_APPLICATION_CREDENTIAL_ID=... OS_APPLICATION_CREDENTIAL_SECRET=... \
#        DDNS_HOSTS="a.duckdns.org b.duckdns.org" ./install.sh
#
# otherwise you are prompted for them when run interactively. Leave a prompt
# blank to write CHANGE_ME placeholders and fill them in later; the timer is
# only enabled once no placeholders remain.
#
# Existing config.ini and secret files are never overwritten.
set -eu
cd "$(dirname "$0")"

CONFIG_DIR=/etc/ddns-secgroup-updater
CONFIG=$CONFIG_DIR/config.ini
SECRET=$CONFIG_DIR/secret
AUTH_URL=${OS_AUTH_URL:-https://keystone.example.com:5000}
REGION=${OS_REGION_NAME:-RegionOne}
CRED_ID=${OS_APPLICATION_CREDENTIAL_ID:-}
CRED_SECRET=${OS_APPLICATION_CREDENTIAL_SECRET:-}
HOSTS=${DDNS_HOSTS:-}

if [ "$(id -u)" -ne 0 ]; then
    echo "install.sh must be run as root" >&2
    exit 1
fi

install -m 0755 ddns-secgroup-updater.py /usr/local/bin/ddns-secgroup-updater
install -m 0644 systemd/ddns-secgroup-updater.service /etc/systemd/system/
install -m 0644 systemd/ddns-secgroup-updater.timer /etc/systemd/system/
systemctl daemon-reload
echo "Installed /usr/local/bin/ddns-secgroup-updater and systemd units"

install -d -m 0755 -o root -g root "$CONFIG_DIR"

# Prompt only for what is missing.
if [ ! -e "$CONFIG" ] && [ -z "$CRED_ID" ] && [ -t 0 ]; then
    printf "OpenStack application credential ID (blank to fill in later): "
    read -r CRED_ID
fi
if [ ! -e "$SECRET" ] && [ -z "$CRED_SECRET" ] && [ -t 0 ]; then
    printf "Application credential secret (blank to fill in later): "
    stty -echo
    read -r CRED_SECRET || true
    stty echo
    echo
fi
if [ ! -e "$CONFIG" ] && [ -z "$HOSTS" ] && [ -t 0 ]; then
    printf "DNS names to allow, space or comma separated (blank to fill in later): "
    read -r HOSTS
fi

# One hostname per indented line under "hosts =".
HOSTS_BLOCK=""
for h in $(printf '%s' "$HOSTS" | tr ',' ' '); do
    HOSTS_BLOCK="$HOSTS_BLOCK
    $h"
done
[ -n "$HOSTS_BLOCK" ] || HOSTS_BLOCK="
    CHANGE_ME"

if [ -e "$CONFIG" ]; then
    echo "Keeping existing $CONFIG"
else
    cat > "$CONFIG.tmp" <<EOF
# $CONFIG
# The application credential secret lives in a separate root-only file.

[openstack]
auth_url = $AUTH_URL
application_credential_id = ${CRED_ID:-CHANGE_ME}
application_credential_secret_file = $SECRET
region = $REGION
interface = public

# ---------------------------------------------------------------------------
# DNS groups: named lists of hostnames (whitespace, newline or comma separated)
# ---------------------------------------------------------------------------

[dnsgroup:default-group]
hosts =$HOSTS_BLOCK

# ---------------------------------------------------------------------------
# Security groups: each one allows ingress from every IP in its DNS groups.
#   dns_groups  one or more dnsgroup names
#   ports       proto[:port[-port]] list: tcp:22, tcp:8000-8100, udp:51820, icmp, any
#   ipv6        also allow AAAA records (default true)
#   create      create the security group if it does not exist (default true)
# ---------------------------------------------------------------------------

[secgroup:default-group]
dns_groups = default-group
ports = tcp:22
ipv6 = true
create = true
EOF
    chmod 0644 "$CONFIG.tmp"
    mv "$CONFIG.tmp" "$CONFIG"
    echo "Created $CONFIG"
fi

if [ -e "$SECRET" ]; then
    echo "Keeping existing $SECRET"
else
    (umask 077; printf '%s\n' "${CRED_SECRET:-CHANGE_ME}" > "$SECRET.tmp")
    mv "$SECRET.tmp" "$SECRET"
    echo "Created $SECRET"
fi
chown root:root "$SECRET"
chmod 0600 "$SECRET"

if grep -q CHANGE_ME "$CONFIG" "$SECRET"; then
    echo
    echo "Replace every CHANGE_ME (credential ID and hosts in $CONFIG, secret in $SECRET), then run:"
    echo "  ddns-secgroup-updater --dry-run"
    echo "  systemctl enable --now ddns-secgroup-updater.timer"
    exit 0
fi

echo "Checking config with a dry run..."
if /usr/local/bin/ddns-secgroup-updater --config "$CONFIG" --dry-run; then
    systemctl enable --now ddns-secgroup-updater.timer
    echo "Enabled ddns-secgroup-updater.timer"
else
    echo "Dry run failed; fix $CONFIG / $SECRET then run: systemctl enable --now ddns-secgroup-updater.timer" >&2
    exit 1
fi
