#!/usr/bin/env python3
"""Keep OpenStack security groups in sync with the IPs of a set of DNS names.

Config (INI, default /etc/ddns-secgroup-updater/config.ini):

    [openstack]
    auth_url = https://keystone.example.com:5000
    application_credential_id = ...
    application_credential_secret_file = /etc/ddns-secgroup-updater/secret
    region = RegionOne          ; optional
    interface = public          ; optional

    [dnsgroup:default-group]
    hosts =
        bob-example.duckdns.org
        carol-example.duckdns.org

    [secgroup:default-group]
    dns_groups = default-group  ; one or more [dnsgroup:*] names
    ports = tcp:22              ; proto[:port[-port]] list, or "any"
    ipv6 = true                 ; also allow AAAA records (default true)
    create = true               ; create the security group if missing

Only ingress rules whose description starts with "ddns-secgroup-updater:" are
managed; any other rules in the group are left untouched. If a DNS name fails
to resolve, its existing rules are kept rather than removed.

The secret file (mode 0600) holds only the application credential secret.
--secret-file overrides the path in the config; the systemd unit uses it to
pass the secret in via LoadCredential.

Uses only the Python standard library.
"""

import argparse
import configparser
import ipaddress
import json
import logging
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_CONFIG = "/etc/ddns-secgroup-updater/config.ini"
DESC_PREFIX = "ddns-secgroup-updater:"
USER_AGENT = "ddns-secgroup-updater/1.0"
HTTP_TIMEOUT = 30

log = logging.getLogger("ddns-secgroup-updater")


class ConfigError(Exception):
    pass


# --------------------------------------------------------------------------
# OpenStack (minimal Keystone v3 + Neutron client)
# --------------------------------------------------------------------------


class OpenStack:
    def __init__(self, auth_url, cred_id, cred_secret, region=None, interface="public"):
        self.auth_url = auth_url.rstrip("/")
        if not self.auth_url.endswith("/v3"):
            self.auth_url += "/v3"
        self.cred_id = cred_id
        self.cred_secret = cred_secret
        self.region = region
        self.interface = interface
        self.token = None
        self.project_id = None
        self.network_url = None

    def _request(self, method, url, body=None, token=True):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Accept", "application/json")
        req.add_header("User-Agent", USER_AGENT)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("X-Auth-Token", self.token)
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
                raw = resp.read()
                return resp, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:500]
            raise RuntimeError(f"{method} {url} -> HTTP {e.code}: {detail}") from None

    def authenticate(self):
        body = {
            "auth": {
                "identity": {
                    "methods": ["application_credential"],
                    "application_credential": {
                        "id": self.cred_id,
                        "secret": self.cred_secret,
                    },
                }
            }
        }
        resp, data = self._request("POST", f"{self.auth_url}/auth/tokens", body, token=False)
        self.token = resp.headers["X-Subject-Token"]
        tok = data["token"]
        self.project_id = tok["project"]["id"]
        for svc in tok.get("catalog", []):
            if svc["type"] != "network":
                continue
            for ep in svc["endpoints"]:
                if ep["interface"] != self.interface:
                    continue
                if self.region and ep.get("region_id", ep.get("region")) != self.region:
                    continue
                self.network_url = ep["url"].rstrip("/")
                break
        if not self.network_url:
            raise RuntimeError(
                f"no network endpoint (interface={self.interface}, region={self.region}) in catalog"
            )
        log.debug("authenticated; project=%s network=%s", self.project_id, self.network_url)

    def net(self, method, path, body=None):
        _, data = self._request(method, f"{self.network_url}/v2.0{path}", body)
        return data

    def find_secgroup(self, name):
        q = urllib.parse.urlencode({"name": name, "project_id": self.project_id})
        groups = self.net("GET", f"/security-groups?{q}")["security_groups"]
        if len(groups) > 1:
            raise RuntimeError(f"multiple security groups named {name!r}; refusing to guess")
        return groups[0] if groups else None

    def create_secgroup(self, name):
        body = {
            "security_group": {
                "name": name,
                "description": "Managed by ddns-secgroup-updater",
            }
        }
        return self.net("POST", "/security-groups", body)["security_group"]

    def list_rules(self, sg_id):
        q = urllib.parse.urlencode({"security_group_id": sg_id})
        return self.net("GET", f"/security-group-rules?{q}")["security_group_rules"]

    def create_rule(self, sg_id, key, host):
        ethertype, proto, pmin, pmax, prefix = key
        rule = {
            "security_group_id": sg_id,
            "direction": "ingress",
            "ethertype": ethertype,
            "remote_ip_prefix": prefix,
            "description": f"{DESC_PREFIX}{host}",
        }
        if proto is not None:
            rule["protocol"] = proto
        if pmin is not None:
            rule["port_range_min"] = pmin
            rule["port_range_max"] = pmax
        return self.net("POST", "/security-group-rules", {"security_group_rule": rule})

    def delete_rule(self, rule_id):
        self.net("DELETE", f"/security-group-rules/{rule_id}")


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------


def split_list(value):
    return [v for v in value.replace(",", " ").split() if v]


def parse_ports(value):
    """Return list of (proto, port_min, port_max); proto None means any."""
    specs = []
    for item in split_list(value):
        item = item.lower()
        if item in ("any", "all"):
            specs.append((None, None, None))
            continue
        proto, _, ports = item.partition(":")
        if proto not in ("tcp", "udp", "icmp", "sctp"):
            raise ConfigError(f"unsupported protocol in ports: {item!r}")
        if not ports:
            specs.append((proto, None, None))
            continue
        if proto == "icmp":
            raise ConfigError(f"icmp does not take a port: {item!r}")
        lo, _, hi = ports.partition("-")
        try:
            lo, hi = int(lo), int(hi or lo)
        except ValueError:
            raise ConfigError(f"bad port range: {item!r}") from None
        if not (1 <= lo <= hi <= 65535):
            raise ConfigError(f"bad port range: {item!r}")
        specs.append((proto, lo, hi))
    if not specs:
        raise ConfigError("ports must not be empty")
    return specs


def read_secret(path):
    try:
        with open(path) as f:
            secret = f.read().strip()
    except OSError as e:
        raise ConfigError(f"cannot read secret file: {e}") from None
    if not secret:
        raise ConfigError(f"secret file {path} is empty")
    return secret


def load_config(path, secret_file=None):
    cp = configparser.ConfigParser(interpolation=None)
    if not cp.read(path):
        raise ConfigError(f"cannot read config file {path}")

    if not cp.has_section("openstack"):
        raise ConfigError("missing [openstack] section")
    o = cp["openstack"]
    try:
        os_cfg = {
            "auth_url": o["auth_url"],
            "cred_id": o["application_credential_id"],
            "region": o.get("region") or None,
            "interface": o.get("interface", "public"),
        }
    except KeyError as e:
        raise ConfigError(f"[openstack] missing {e.args[0]}") from None
    secret_file = secret_file or o.get("application_credential_secret_file")
    if not secret_file:
        raise ConfigError("[openstack] missing application_credential_secret_file")
    os_cfg["cred_secret"] = read_secret(secret_file)

    dns_groups = {}
    secgroups = {}
    for section in cp.sections():
        kind, _, name = section.partition(":")
        name = name.strip()
        if kind == "dnsgroup":
            hosts = split_list(cp[section].get("hosts", ""))
            if not hosts:
                raise ConfigError(f"[{section}] has no hosts")
            dns_groups[name] = hosts
        elif kind == "secgroup":
            s = cp[section]
            groups = split_list(s.get("dns_groups", ""))
            if not groups:
                raise ConfigError(f"[{section}] has no dns_groups")
            secgroups[name] = {
                "dns_groups": groups,
                "ports": parse_ports(s.get("ports", "")),
                "ipv6": s.getboolean("ipv6", True),
                "create": s.getboolean("create", True),
            }
        elif section != "openstack":
            raise ConfigError(f"unknown section [{section}]")

    if not secgroups:
        raise ConfigError("no [secgroup:*] sections defined")
    for sg, cfg in secgroups.items():
        for g in cfg["dns_groups"]:
            if g not in dns_groups:
                raise ConfigError(f"[secgroup:{sg}] references unknown dns group {g!r}")
    return os_cfg, dns_groups, secgroups


# --------------------------------------------------------------------------
# Sync logic
# --------------------------------------------------------------------------


def resolve(host):
    """Return set of ip_address objects, or None if resolution failed."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        log.warning("DNS lookup failed for %s: %s", host, e)
        return None
    return {ipaddress.ip_address(info[4][0]) for info in infos}


def rule_key(ethertype, proto, pmin, pmax, prefix):
    if proto is not None:
        proto = str(proto).lower()
        if ethertype == "IPv6" and proto == "icmp":
            proto = "ipv6-icmp"
    net = ipaddress.ip_network(prefix, strict=False) if prefix else None
    return (ethertype, proto, pmin, pmax, str(net) if net else None)


def sync_secgroup(osc, name, cfg, dns_groups, resolved, dry_run):
    hosts = []
    for g in cfg["dns_groups"]:
        for h in dns_groups[g]:
            if h not in hosts:
                hosts.append(h)

    desired = {}  # key -> host
    failed_hosts = set()
    for host in hosts:
        ips = resolved.get(host)
        if ips is None:
            failed_hosts.add(host)
            continue
        for ip in sorted(ips, key=lambda a: (a.version, int(a))):
            if ip.version == 6 and not cfg["ipv6"]:
                continue
            ethertype = f"IPv{ip.version}"
            prefix = f"{ip}/{ip.max_prefixlen}"
            for proto, pmin, pmax in cfg["ports"]:
                desired.setdefault(rule_key(ethertype, proto, pmin, pmax, prefix), host)

    sg = osc.find_secgroup(name)
    if sg is None:
        if not cfg["create"]:
            raise RuntimeError(f"security group {name!r} does not exist and create=false")
        if dry_run:
            log.info("[%s] would create security group", name)
            existing_rules = []
            sg_id = "<new>"
        else:
            sg = osc.create_secgroup(name)
            log.info("[%s] created security group %s", name, sg["id"])
            sg_id = sg["id"]
            existing_rules = osc.list_rules(sg_id)
    else:
        sg_id = sg["id"]
        existing_rules = osc.list_rules(sg_id)

    existing = {}
    for r in existing_rules:
        desc = r.get("description") or ""
        if r["direction"] != "ingress" or not desc.startswith(DESC_PREFIX):
            continue
        key = rule_key(
            r["ethertype"], r["protocol"], r["port_range_min"], r["port_range_max"],
            r["remote_ip_prefix"],
        )
        existing.setdefault(key, []).append(r)

    added = removed = kept_stale = 0
    for key, rules in existing.items():
        for i, r in enumerate(rules):
            owner = r["description"][len(DESC_PREFIX):]
            if key in desired and i == 0:
                continue
            if key not in desired and owner in failed_hosts:
                log.info("[%s] keeping %s for %s (DNS lookup failed)", name, key[4], owner)
                kept_stale += 1
                continue
            log.info("[%s] removing %s %s %s-%s from %s",
                     name, key[0], key[1] or "any", key[2], key[3], key[4])
            if not dry_run:
                osc.delete_rule(r["id"])
            removed += 1

    for key, host in desired.items():
        if key in existing:
            continue
        log.info("[%s] adding %s %s %s-%s from %s (%s)",
                 name, key[0], key[1] or "any", key[2], key[3], key[4], host)
        if not dry_run:
            osc.create_rule(sg_id, key, host)
        added += 1

    log.info("[%s] %d rules desired, %d added, %d removed%s",
             name, len(desired), added, removed,
             f", {kept_stale} kept for unresolvable hosts" if kept_stale else "")
    return not failed_hosts


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("-c", "--config", default=DEFAULT_CONFIG, help=f"default {DEFAULT_CONFIG}")
    ap.add_argument("-s", "--secret-file",
                    help="override application_credential_secret_file from the config")
    ap.add_argument("-n", "--dry-run", action="store_true", help="show changes without applying")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(message)s",
    )

    try:
        os_cfg, dns_groups, secgroups = load_config(args.config, args.secret_file)
    except ConfigError as e:
        log.error("config error: %s", e)
        return 2

    all_hosts = {h for g in dns_groups.values() for h in g}
    resolved = {h: resolve(h) for h in sorted(all_hosts)}
    for h, ips in resolved.items():
        if ips is not None:
            log.debug("%s -> %s", h, ", ".join(sorted(map(str, ips))))

    osc = OpenStack(**os_cfg)
    try:
        osc.authenticate()
    except Exception as e:
        log.error("authentication failed: %s", e)
        return 1

    ok = True
    for name, cfg in secgroups.items():
        try:
            ok &= sync_secgroup(osc, name, cfg, dns_groups, resolved, args.dry_run)
        except Exception as e:
            log.error("[%s] sync failed: %s", name, e)
            ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
