"""The live lab is described in four places that must agree:

    lab/docker-compose.yml     networks, bridge names, subnets, container addresses
    config.yaml                which bridges NetGuard sniffs, whitelist
    lab/attack.sh, attacks/    which container runs which script, against which address
    lab/run_test_matrix.py     the test plan: container, script, expected rule

If one changes and another does not (a server moves, a container is renamed, a subnet grows),
nothing crashes: NetGuard watches the wrong bridge, blocks a gateway, or the test matrix
reports 0% detection on the demo laptop. These tests read the files and catch that in CI,
without Docker or root.
"""

import importlib.util
import ipaddress
import re
from pathlib import Path

import pytest
import yaml

from netguard.config import load_config
from netguard.detect.rules import RULES_BY_ID

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "lab"
COMPOSE = yaml.safe_load((LAB / "docker-compose.yml").read_text())
CFG = load_config(ROOT / "config.yaml")
IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b")

# compose network name -> (bridge name, subnet, gateway); only networks with a fixed subnet
NETWORKS = {
    name: (net["driver_opts"]["com.docker.network.bridge.name"],
           ipaddress.ip_network(net["ipam"]["config"][0]["subnet"]),
           ipaddress.ip_address(net["ipam"]["config"][0]["gateway"]))
    for name, net in COMPOSE["networks"].items() if net.get("ipam")
}


def fixed_addresses(svc: dict) -> dict[str, ipaddress.IPv4Address]:
    """network -> the service's fixed address on it (`networks: [mgmt]` has none)."""
    nets = svc.get("networks") or {}
    if isinstance(nets, list):
        return {}
    return {name: ipaddress.ip_address(n["ipv4_address"])
            for name, n in nets.items() if isinstance(n, dict) and n.get("ipv4_address")}


# container name -> its addresses
CONTAINERS = {svc["container_name"]: list(fixed_addresses(svc).values()) for svc in COMPOSE["services"].values()}
CONTAINER_IPS = {ip for ips in CONTAINERS.values() for ip in ips}
GATEWAYS = {gw for _, _, gw in NETWORKS.values()}


def _load_matrix():
    spec = importlib.util.spec_from_file_location("run_test_matrix", LAB / "run_test_matrix.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.MATRIX


def test_netguard_sniffs_every_lab_bridge_with_the_right_subnet():
    sniffed = {i.name: ipaddress.ip_network(i.subnet) for i in CFG.interfaces}
    in_compose = {bridge: subnet for bridge, subnet, _ in NETWORKS.values()}
    assert sniffed == in_compose


def test_setup_host_routes_the_same_bridges():
    script = (LAB / "setup_host.sh").read_text()
    bridges = re.search(r"for br in ([\w\- ]+); do", script).group(1).split()
    assert set(bridges) == {i.name for i in CFG.interfaces}
    # the DOCKER-USER ACCEPT rules must cover every lab subnet, or Docker drops routed traffic
    allowed = {ipaddress.ip_network(n) for n in re.findall(r"-[sd] ([\d./]+)", script)}
    for _, subnet, _ in NETWORKS.values():
        assert any(subnet.subnet_of(a) for a in allowed), f"{subnet} not allowed in setup_host.sh"


def test_container_addresses_are_inside_their_networks():
    for svc in COMPOSE["services"].values():
        for net_name, ip in fixed_addresses(svc).items():
            _, subnet, gateway = NETWORKS[net_name]
            assert ip in subnet and ip != gateway, f"{svc['container_name']}: {ip} vs {subnet}"


def test_gateways_and_servers_are_never_blocked():
    """The host is every lab network's gateway, and a spoofed flood can make a server look
    like an attacker: both must be whitelisted, or NetGuard can cut off the whole lab."""
    servers = [ip for name in ("ng-web", "ng-ftp", "ng-dns") for ip in CONTAINERS[name]]
    for ip in [*GATEWAYS, *servers]:
        assert CFG.is_whitelisted(str(ip)), f"{ip} is not in config.yaml's whitelist"
    for name in ("ng-attacker", "ng-insider", "ng-client"):
        for ip in CONTAINERS[name]:
            assert not CFG.is_whitelisted(str(ip)), f"{name} ({ip}) is whitelisted: it can never be blocked"


def test_attack_sh_knows_every_attack_script():
    script = (LAB / "attack.sh").read_text()
    names = {n for labels in re.findall(r"^\s*([a-z_|]+)\)", script, re.M) for n in labels.split("|")}
    scripts = {p.stem for p in (LAB / "attacks").glob("*.sh")} - {"normal_traffic"}
    assert scripts <= names, f"scripts attack.sh cannot run: {scripts - names}"
    assert names - {"normal"} <= scripts, f"attack.sh names without a script: {names - {'normal'} - scripts}"
    for container in re.findall(r"docker exec (ng-[\w-]+)", script):
        assert container in CONTAINERS, f"attack.sh uses {container}, not in docker-compose.yml"


def test_attack_scripts_only_target_lab_addresses():
    """Every address written in an attack script is a lab container, a gateway or a lab subnet,
    so moving a server in docker-compose.yml without updating the scripts fails here."""
    for path in sorted((LAB / "attacks").glob("*.sh")):
        for text in IP_RE.findall(path.read_text()):
            if "/" in text:
                net = ipaddress.ip_network(text)
                ok = any(net.subnet_of(s) for _, s, _ in NETWORKS.values())
            else:
                ip = ipaddress.ip_address(text)
                ok = ip in CONTAINER_IPS or ip in GATEWAYS
            assert ok, f"{path.name}: {text} is not a lab host or subnet"


@pytest.mark.parametrize("name", sorted(_load_matrix()))
def test_matrix_entry_matches_the_lab(name):
    container, cmd, rule_id, _ = _load_matrix()[name]
    assert container in CONTAINERS, f"{name}: no container {container}"
    service = next(s for s in COMPOSE["services"].values() if s["container_name"] == container)
    mounts = {v.split(":")[1]: v.split(":")[0] for v in service.get("volumes", [])}
    assert mounts.get("/attacks") == "./attacks", f"{container} does not mount lab/attacks at /attacks"
    assert (LAB / "attacks" / Path(cmd[0]).name).is_file(), f"{name}: {cmd[0]} missing"
    assert rule_id in RULES_BY_ID and CFG.rule(rule_id).enabled, f"{name}: rule {rule_id} missing or off"
