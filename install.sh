#!/bin/sh
# Install ddns-secgroup-updater, its systemd service/timer and a boilerplate
# config. Run as root.
#
# The application credential can be supplied via environment variables
# (preferred over arguments, which would show up in `ps`):
#
#   sudo OS_APPLICATION_CREDENTIAL_ID=... OS_APPLICATION_CREDENTIAL_SECRET=... ./install.sh
#
# otherwise you are prompted for it when run interactively. Leave the prompt
# blank to write placeholders and fill them in later.
#
# An existing /etc/ddns-secgroup-updater.ini is never overwritten.
set -eu
cd "$(dirname "$0")"

CONFIG=/etc/ddns-secgroup-updater.ini
AUTH_URL=${OS_AUTH_URL:-https://keystone.example.com:5000}
REGION=${OS_REGION_NAME:-RegionOne}
CRED_ID=${OS_APPLICATION_CREDENTIAL_ID:-}
CRED_SECRET=${OS_APPLICATION_CREDENTIAL_SECRET:-}

if [ "$(id -u)" -ne 0 ]; then
    echo "install.sh must be run as root" >&2
    exit 1
fi

install -m 0755 ddns-secgroup-updater.py /usr/local/bin/ddns-secgroup-updater
install -m 0644 systemd/ddns-secgroup-updater.service /etc/systemd/system/
install -m 0644 systemd/ddns-secgroup-updater.timer /etc/systemd/system/
systemctl daemon-reload
echo "Installed /usr/local/bin/ddns-secgroup-updater and systemd units"

write_config() {
    umask 077
    cat > "$CONFIG.tmp" <<EOF
# $CONFIG  (contains a secret: keep it root:root 0600)

[openstack]
auth_url = $AUTH_URL
application_credential_id = $1
application_credential_secret = $2
region = $REGION
interface = public

# ---------------------------------------------------------------------------
# DNS groups: named lists of hostnames (whitespace, newline or comma separated)
# ---------------------------------------------------------------------------

[dnsgroup:hpc-users]
hosts =
    bob-example.duckdns.org
    carol-example.duckdns.org

# ---------------------------------------------------------------------------
# Security groups: each one allows ingress from every IP in its DNS groups.
#   dns_groups  one or more dnsgroup names
#   ports       proto[:port[-port]] list: tcp:22, tcp:8000-8100, udp:51820, icmp, any
#   ipv6        also allow AAAA records (default true)
#   create      create the security group if it does not exist (default true)
# ---------------------------------------------------------------------------

[secgroup:ddns-hpc-users]
dns_groups = hpc-users
ports = tcp:22
ipv6 = true
create = true
EOF
    chown root:root "$CONFIG.tmp"
    chmod 0600 "$CONFIG.tmp"
    mv "$CONFIG.tmp" "$CONFIG"
}

if [ -e "$CONFIG" ]; then
    echo "Keeping existing $CONFIG"
    chown root:root "$CONFIG"
    chmod 0600 "$CONFIG"
else
    if [ -z "$CRED_ID" ] && [ -t 0 ]; then
        printf "OpenStack application credential ID (blank to fill in later): "
        read -r CRED_ID
        if [ -n "$CRED_ID" ]; then
            printf "Application credential secret: "
            stty -echo
            read -r CRED_SECRET
            stty echo
            echo
        fi
    fi
    write_config "${CRED_ID:-CHANGE_ME}" "${CRED_SECRET:-CHANGE_ME}"
    echo "Created $CONFIG"
fi

if grep -q CHANGE_ME "$CONFIG"; then
    echo
    echo "Edit $CONFIG to set the application credential, then run:"
    echo "  ddns-secgroup-updater --dry-run"
    echo "  systemctl enable --now ddns-secgroup-updater.timer"
    exit 0
fi

echo "Checking config with a dry run..."
if /usr/local/bin/ddns-secgroup-updater --config "$CONFIG" --dry-run; then
    systemctl enable --now ddns-secgroup-updater.timer
    echo "Enabled ddns-secgroup-updater.timer"
else
    echo "Dry run failed; fix $CONFIG then run: systemctl enable --now ddns-secgroup-updater.timer" >&2
    exit 1
fi
