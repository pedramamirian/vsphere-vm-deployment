"""Static IP checks: is what the user typed a sensible address, gateway and DNS list, and is the address
already in use by a VM or ESXi host that vCenter/ESXi can see?

Everything here is read-only. Conflicts are found from what VMware Tools reports for running VMs and from the
ESXi hosts' VMkernel addresses; physical devices and VMs without VMware Tools are invisible to it, which the
messages say.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from .errors import DeploymentError

_DOTTED = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


# ------------------------------------------------------------------------------------------ input checks
def _parse_ipv4(text: str, what: str) -> tuple[ipaddress.IPv4Address | None, str | None]:
    t = text.strip()
    if not _DOTTED.match(t):
        return None, f"{what} '{t}' is not an IPv4 address: use four numbers from 0 to 255 separated by dots, " \
                     "e.g. 192.0.2.10"
    parts = t.split(".")
    for part in parts:
        if int(part) > 255:
            return None, f"{what} '{t}': each number must be 0-255 ('{part}' is too big)"
    if any(len(part) > 1 and part.startswith("0") for part in parts):
        fixed = ".".join(str(int(x)) for x in parts)
        return None, f"{what} '{t}': numbers must not have leading zeros (did you mean {fixed}?)"
    return ipaddress.IPv4Address(t), None


def _special(ip: ipaddress.IPv4Address) -> str | None:
    for test, kind in ((ip.is_unspecified, "an unspecified (0.0.0.0)"), (ip.is_loopback, "a loopback"),
                       (ip.is_multicast, "a multicast"), (ip.is_link_local, "a link-local (169.254.x.x)"),
                       (ip.is_reserved, "a reserved")):
        if test:
            return kind
    return None


def address_error(text: str) -> str | None:
    """Problem with an 'address/prefix' entry, or None."""
    t = (text or "").strip()
    if "/" not in t:
        return f"Add the subnet prefix after a slash, e.g. {t or '192.0.2.10'}/24 (/24 = mask 255.255.255.0)"
    ip_text, _, prefix_text = t.partition("/")
    ip, err = _parse_ipv4(ip_text, "Address")
    if err:
        return err
    if _DOTTED.match(prefix_text.strip()):
        try:
            prefix = ipaddress.IPv4Network(f"0.0.0.0/{prefix_text.strip()}").prefixlen
            return f"Write the mask as a prefix: {ip}/{prefix} (instead of /{prefix_text.strip()})"
        except ValueError:
            return f"'{prefix_text}' is not a valid subnet mask"
    if not prefix_text.strip().isdigit() or not 1 <= int(prefix_text) <= 32:
        return "The prefix after the slash must be a number from 1 to 32 (e.g. /24 = mask 255.255.255.0)"
    kind = _special(ip)
    if kind:
        return f"{ip} is {kind} address and cannot be used for a VM"
    net = ipaddress.IPv4Interface(f"{ip}/{int(prefix_text)}").network
    if net.prefixlen <= 30:
        first, last = net.network_address + 1, net.broadcast_address - 1
        if ip == net.network_address:
            return f"{ip} is the network address of {net}; use an address from {first} to {last}"
        if ip == net.broadcast_address:
            return f"{ip} is the broadcast address of {net}; use an address from {first} to {last}"
    return None


def suggested_gateway(address: str) -> str | None:
    """The first usable address of the VM's subnet, the most common gateway (e.g. .1 in a /24)."""
    if address_error(address):
        return None
    iface = ipaddress.IPv4Interface(address.strip())
    if iface.network.prefixlen >= 31:
        return None
    first = iface.network.network_address + 1
    return str(first if first != iface.ip else first + 1)


def gateway_error(text: str, address: str) -> str | None:
    gw, err = _parse_ipv4(text, "Gateway")
    if err:
        return err
    if address_error(address):
        return None  # the address itself is reported first
    iface = ipaddress.IPv4Interface(address.strip())
    net = iface.network
    if gw not in net:
        hint = suggested_gateway(address)
        return (f"Gateway {gw} is not in the VM's subnet {net} (from {address.strip()}). It has to be inside it"
                + (f", e.g. {hint}." if hint else "."))
    if gw == iface.ip:
        return "The gateway cannot be the VM's own address"
    if net.prefixlen <= 30 and gw in (net.network_address, net.broadcast_address):
        return f"{gw} is the {'network' if gw == net.network_address else 'broadcast'} address of {net}"
    return None


def dns_error(servers: list[str]) -> str | None:
    for s in servers:
        ip, err = _parse_ipv4(s, "DNS server")
        if err:
            return err
        kind = _special(ip)
        if kind and not ip.is_loopback:
            return f"DNS server {ip} is {kind} address"
    return None


def describe(address: str) -> str:
    iface = ipaddress.IPv4Interface(address.strip())
    net = iface.network
    return f"{iface.ip} in {net} (mask {net.netmask})"


# ------------------------------------------------------------------------------------------ conflicts
@dataclass
class IpUse:
    ip: str
    prefix: int | None  # None if not reported
    owner: str  # "VM 'name'" or "ESXi host 'name' (vmk0)"
    network: str | None  # portgroup name, None if unknown
    host: str  # ESXi host the VM runs on / the host itself
    vm_id: str | None = None  # the VM's ID (names are only unique within a folder); None for a host


def ip_uses(conn, unread: list[str] | None = None) -> list[IpUse]:
    """IPv4 addresses reported by running VMs (VMware Tools) and by ESXi hosts' VMkernel adapters. A read that fails
    raises DeploymentError: "nothing uses it" and "no answer" must not look the same. `unread` is given the hosts and
    VMs whose addresses the server did not give (unread_note words it): what they use is not in the result. A running
    VM without VMware Tools reports none, which is not a failed read."""
    from pyVmomi import vim

    from .inventory import collect, display
    from .tasks import fault_message

    refused: list[tuple[object, str]] = []
    try:
        host_rows = collect(conn, vim.HostSystem, ["name", "config.network.vnic"], strict=True)
        vm_rows = collect(conn, vim.VirtualMachine, ["name", "guest.net", "runtime.host", "runtime.powerState"],
                          strict=True, refused=refused)
    except Exception as e:  # noqa: BLE001
        raise DeploymentError(f"the addresses in use could not be read ({fault_message(e)})") from e
    unread = [] if unread is None else unread
    withheld = {(getattr(obj, "_moId", None), path) for obj, path in refused}
    hosts = {}
    uses: list[IpUse] = []
    for obj, props in host_rows:
        name = props.get("name", "?")
        hosts[obj._moId] = name  # noqa: SLF001
        if props.get("config.network.vnic") is None:  # every ESXi host has at least one
            unread.append(f"ESXi host '{name}'")
        for vnic in props.get("config.network.vnic") or []:
            ip = getattr(getattr(vnic.spec, "ip", None), "ipAddress", None)
            if ip and ":" not in ip:
                mask = getattr(vnic.spec.ip, "subnetMask", None)
                prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen if mask else None
                uses.append(IpUse(ip, prefix, f"ESXi host '{name}' ({vnic.device})", vnic.portgroup or None, name))
    for vm, props in vm_rows:
        owner, vm_id = f"VM '{display(props.get('name')) or '?'}'", getattr(vm, "_moId", None)
        state = props.get("runtime.powerState")
        if state is None or (state == "poweredOn" and (vm_id, "guest.net") in withheld):
            unread.append(owner)
        if state != "poweredOn":
            continue
        host_ref = props.get("runtime.host")
        host = hosts.get(getattr(host_ref, "_moId", None), "?")
        for nic in props.get("guest.net") or []:
            configs = getattr(getattr(nic, "ipConfig", None), "ipAddress", None) or []
            seen = set()
            for c in configs:
                if c.ipAddress and ":" not in c.ipAddress:
                    seen.add(c.ipAddress)
                    uses.append(IpUse(c.ipAddress, c.prefixLength, owner, nic.network, host, vm_id))
            for ip in nic.ipAddress or []:
                if ":" not in ip and ip not in seen:
                    uses.append(IpUse(ip, None, owner, nic.network, host, vm_id))
    return uses


def unread_note(unread: list[str]) -> str | None:
    """Why ip_uses() is incomplete, or None when it is not."""
    if not unread:
        return None
    more = f" and {len(unread) - 3} more" if len(unread) > 3 else ""
    return f"the server did not give the addresses of {', '.join(unread[:3])}{more}"


def not_checked(address: str, problem: str) -> str:
    """The blocker for a static address when ip_uses() failed or is incomplete: it is not used on a guess. (What the
    server cannot know, such as a powered-off VM's address, is not a failed check: see ip_uses.)"""
    return (f"{address.split('/')[0]} was not checked, so it is not used: {problem}. When the server gives this again "
            "(reconnect the host, give this account read access), run this again, or use DHCP.")


def find_conflicts(uses: list[IpUse], address: str, network: str, *, ignore_vm: str | None = None) \
        -> tuple[list[str], list[str]]:
    """(blockers, warnings) for putting `address` (CIDR) on portgroup `network`. `ignore_vm`: the ID of the VM that
    is replaced, whose address is free by then. Not its name: another folder may hold a VM of the same name."""
    iface = ipaddress.IPv4Interface(address.strip())
    ip = str(iface.ip)
    blockers: list[str] = []
    warnings: list[str] = []
    subnets_here: set[ipaddress.IPv4Network] = set()
    for u in uses:
        if ignore_vm and u.vm_id == ignore_vm:
            continue
        if u.network == network and u.prefix and u.owner.startswith("VM"):
            subnets_here.add(ipaddress.IPv4Interface(f"{u.ip}/{u.prefix}").network)
        if u.ip != ip:
            continue
        where = f"on network {u.network}" if u.network else "on an unknown network"
        if u.network == network and u.owner.startswith("VM"):
            blockers.append(f"{ip} is already used by {u.owner} {where} (host {u.host}).")
        else:
            warnings.append(f"{ip} is also used by {u.owner} {where} (host {u.host}). That is a conflict if that "
                            f"network and {network} are the same subnet/VLAN.")
    if subnets_here and iface.network not in subnets_here and not any(iface.ip in n for n in subnets_here):
        shown = ", ".join(str(n) for n in sorted(subnets_here, key=lambda n: (int(n.network_address), n.prefixlen)))
        warnings.append(f"Other VMs on {network} use {shown}, but {address.strip()} is in {iface.network}. Check that "
                        "you picked the right network and address.")
    return blockers, warnings
