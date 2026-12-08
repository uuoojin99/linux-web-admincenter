"""Network 서비스 계층.

조회: ip -j (주소·링크·경로), resolvectl / resolv.conf (DNS), nmcli (NetworkManager 연결 정보).
변경: helper net.link (인터페이스 up/down), net.config (NetworkManager 연결의 IPv4·DNS 변경).
"""
from __future__ import annotations

import ipaddress
import json
import re

from lac.core import ops, runner

IFNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$")


def _ipj(*args) -> list:
    out = runner.run("ip", ["-j", *args]).stdout
    try:
        return json.loads(out or "[]")
    except ValueError:
        return []


def _nm_devices() -> dict[str, dict]:
    try:
        out = runner.run("nmcli", ["-t", "-f", "DEVICE,TYPE,STATE,CONNECTION,CON-UUID", "device"],
                         check=False, timeout=5, utf8=True).stdout
    except runner.CommandError:
        return {}
    devs = {}
    for line in out.splitlines():
        p = re.split(r"(?<!\\):", line)
        if len(p) >= 5:
            devs[p[0]] = {"type": p[1], "state": p[2], "connection": p[3].replace("\\:", ":") or None,
                          "uuid": p[4] or None}
    return devs


def _nm_connection(uuid: str) -> dict:
    out = runner.run("nmcli", ["-g", "ipv4.method,ipv4.addresses,ipv4.gateway,ipv4.dns,"
                                     "ipv4.ignore-auto-dns", "connection", "show", "uuid", uuid],
                     check=False, timeout=5).stdout.splitlines()
    keys = ("method", "addresses", "gateway", "dns", "ignore_auto_dns")
    d = dict(zip(keys, out + [""] * (5 - len(out))))
    d["dns"] = [x for x in re.split(r"[ ,]+", d.get("dns", "")) if x]
    return d


def dns_info() -> dict:
    links: dict[str, list[str]] = {}
    global_dns: list[str] = []
    try:
        out = runner.run("resolvectl", ["dns"], check=False, timeout=5).stdout
        for line in out.splitlines():
            head, _, servers = line.partition(":")
            vals = servers.split()
            m = re.search(r"\((.+)\)", head)
            if head.strip() == "Global":
                global_dns = vals
            elif m:
                links[m.group(1)] = vals
    except runner.CommandError:
        pass
    resolv, search = [], []
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as f:
            for line in f:
                p = line.split()
                if len(p) >= 2 and p[0] == "nameserver":
                    resolv.append(p[1])
                elif p and p[0] == "search":
                    search = p[1:]
    except OSError:
        pass
    return {"global": global_dns, "links": links, "resolv_conf": resolv, "search": search}


def overview() -> dict:
    nm = _nm_devices()
    routes = _ipj("route", "show")
    routes6 = _ipj("-6", "route", "show")
    defaults = [r for r in routes if r.get("dst") == "default"]
    default_devs = {r.get("dev") for r in defaults}
    ifaces = []
    for link in _ipj("addr", "show"):
        name = link.get("ifname")
        addrs = []
        for a in link.get("addr_info", []):
            entry = {"family": "IPv4" if a.get("family") == "inet" else "IPv6",
                     "address": a.get("local"), "prefix": a.get("prefixlen"),
                     "scope": a.get("scope"), "dynamic": bool(a.get("dynamic"))}
            if a.get("family") == "inet":
                net = ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}").network
                entry["netmask"] = str(net.netmask)
                entry["network"] = str(net)
            addrs.append(entry)
        dev = nm.get(name, {})
        conn = _nm_connection(dev["uuid"]) if dev.get("uuid") else None
        ifaces.append({
            "name": name, "state": link.get("operstate"), "flags": link.get("flags", []),
            "up": "UP" in link.get("flags", []), "mtu": link.get("mtu"),
            "mac": link.get("address"), "type": link.get("link_type"), "addresses": addrs,
            "nm": dev or None, "connection": conn, "default_route": name in default_devs,
            "loopback": link.get("link_type") == "loopback",
        })
    return {"interfaces": ifaces, "routes": routes, "routes6": routes6,
            "gateways": [{"gateway": r.get("gateway"), "dev": r.get("dev"), "metric": r.get("metric"),
                          "protocol": r.get("protocol")} for r in defaults],
            "dns": dns_info()}


def set_link(ifname: str, up: bool) -> dict:
    return ops.perform("net.link", {"ifname": ifname, "state": "up" if up else "down"}, target=ifname)


def configure(ifname: str, data: dict) -> dict:
    params = {"ifname": ifname, "confirm": data.get("confirm"), "method": data.get("method")}
    for k in ("address", "gateway"):
        if data.get(k):
            params[k] = data[k]
    if "dns" in data:
        params["dns"] = data["dns"]
    return ops.perform("net.config", params, target=ifname)
