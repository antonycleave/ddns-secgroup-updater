# ddns-secgroup-updater

Keeps OpenStack security groups in sync with the current IP addresses of a set
of dynamic DNS names (e.g. DuckDNS). Each run resolves every configured
hostname and adds or removes ingress rules so that only the current addresses
are allowed in.

- Single Python 3 script, standard library only (no pip installs)
- Authenticates with a restricted OpenStack **application credential**
- Runs every 2 minutes from a sandboxed systemd timer

## How it works

1. Resolve every hostname in the config (A records, plus AAAA if `ipv6 = true`).
2. Sign in to Keystone with the application credential and find the Neutron endpoint.
3. For each `[secgroup:NAME]`, create the group if it doesn't exist (`create = true`).
   Then make its managed ingress rules match *(resolved IPs × configured ports)*.

Safety behaviour:

- Only rules whose description starts with `ddns-secgroup-updater:` are
  managed. Rules you add by hand, and the default egress rules, are left alone.
- If a hostname fails to resolve, its existing rules are **kept**, so a DNS
  hiccup doesn't lock anyone out.
- A hostname removed from the config has its rules removed on the next run.

## Install

As root, on the machine that should run the updater:

```sh
sudo OS_APPLICATION_CREDENTIAL_ID=<id> OS_APPLICATION_CREDENTIAL_SECRET=<secret> \
     DDNS_HOSTS="alice-example.duckdns.org bob-example.duckdns.org" ./install.sh
```

Or run `sudo ./install.sh` interactively and it will prompt for the credential
(secret hidden) and the DNS names. Leave the prompts blank to write `CHANGE_ME`
placeholders and fill them in later.

The new config has one DNS group and one security group, both named
`default-group`.

The installer:

- installs the script to `/usr/local/bin/ddns-secgroup-updater`
- installs `ddns-secgroup-updater.service` and `.timer` into `/etc/systemd/system/`
- creates `/etc/ddns-secgroup-updater/config.ini` (0644) and
  `/etc/ddns-secgroup-updater/secret` (root:root 0600) **only if they don't exist**
- if no `CHANGE_ME` placeholders remain, does a dry run and enables the timer once it passes

Re-running the installer upgrades the script and units and keeps your config.

`OS_AUTH_URL` and `OS_REGION_NAME` can also be set to override the defaults
written into a new config.

## Application credential

Create one scoped to the target project, restricted with access rules to the
security group APIs only:

```sh
openstack application credential create ddns-secgroup-updater \
  --description "DDNS updater: security groups only" \
  --access-rules '[
    {"service":"network","method":"GET",   "path":"/v2.0/security-groups"},
    {"service":"network","method":"GET",   "path":"/v2.0/security-groups/*"},
    {"service":"network","method":"POST",  "path":"/v2.0/security-groups"},
    {"service":"network","method":"PUT",   "path":"/v2.0/security-groups/*"},
    {"service":"network","method":"DELETE","path":"/v2.0/security-groups/*"},
    {"service":"network","method":"GET",   "path":"/v2.0/security-group-rules"},
    {"service":"network","method":"GET",   "path":"/v2.0/security-group-rules/*"},
    {"service":"network","method":"POST",  "path":"/v2.0/security-group-rules"},
    {"service":"network","method":"DELETE","path":"/v2.0/security-group-rules/*"}
  ]'
```

The secret is shown only once, so store it somewhere safe (e.g. 1Password).
Every other API call made with this credential is refused (HTTP 401). In
particular it cannot attach the group to servers. Do that yourself:

```sh
openstack server add security group <server> default-group
```

If the security group already exists, you can drop the `POST`/`PUT`/`DELETE`
rules on `/v2.0/security-groups*` and set `create = false`. The credential can
then only read groups and manage their rules.

## Configuration

`/etc/ddns-secgroup-updater/config.ini`:

```ini
[openstack]
auth_url = https://keystone.example.com:5000
application_credential_id = <id>
application_credential_secret_file = /etc/ddns-secgroup-updater/secret
region = RegionOne
interface = public

# Named lists of hostnames (whitespace, newline or comma separated)
[dnsgroup:default-group]
hosts =
    bob-example.duckdns.org
    carol-example.duckdns.org

# One section per security group to maintain
[secgroup:default-group]
dns_groups = default-group
ports = tcp:22
ipv6 = true
create = true
```

| Section / key | Meaning |
|---|---|
| `[dnsgroup:NAME]` `hosts` | Hostnames in this group |
| `[secgroup:NAME]` | Security group `NAME` in the credential's project |
| `dns_groups` | One or more dnsgroup names; a host listed in several is used once |
| `ports` | List of `proto[:port[-port]]`: `tcp:22`, `tcp:8000-8100`, `udp:51820`, `icmp`, `tcp` (all TCP ports) or `any` (all protocols) |
| `ipv6` | Also allow AAAA addresses (default `true`) |
| `create` | Create the security group if it's missing (default `true`) |

You can define any number of security groups, and several can share the same
DNS groups:

```ini
[dnsgroup:admins]
hosts = alice-example.duckdns.org

[secgroup:ddns-ssh]
dns_groups = default-group admins
ports = tcp:22

[secgroup:ddns-web]
dns_groups = admins
ports = tcp:443, tcp:8080
```

`/etc/ddns-secgroup-updater/secret` contains just the secret on one line. Keep
it `root:root 0600`. systemd passes a private copy to the service via
`LoadCredential`, so the service itself runs as an unprivileged dynamic user.

## Usage

```sh
# See what would change, without changing anything (needs root to read the secret)
sudo ddns-secgroup-updater --dry-run -v

# Run a sync now
sudo systemctl start ddns-secgroup-updater.service

# Logs and schedule
journalctl -u ddns-secgroup-updater
systemctl list-timers ddns-secgroup-updater.timer
```

Options:

| Option | |
|---|---|
| `-c, --config PATH` | Config file (default `/etc/ddns-secgroup-updater/config.ini`) |
| `-s, --secret-file PATH` | Overrides `application_credential_secret_file` |
| `-n, --dry-run` | Log the changes without applying them |
| `-v, --verbose` | Also log resolved addresses and endpoints |

Exit codes: `0` success, `1` an OpenStack error or a hostname that failed to
resolve, `2` config error.

To change how often it runs, edit `OnUnitActiveSec=` in the timer
(`systemctl edit ddns-secgroup-updater.timer`).

## Uninstall

```sh
sudo systemctl disable --now ddns-secgroup-updater.timer
sudo rm /etc/systemd/system/ddns-secgroup-updater.{service,timer} /usr/local/bin/ddns-secgroup-updater
sudo systemctl daemon-reload
sudo rm -r /etc/ddns-secgroup-updater   # contains the secret
```

The security group and its rules stay in OpenStack. Delete them there if they
are no longer needed, and revoke the application credential:
`openstack application credential delete ddns-secgroup-updater`.
