"""How each target is reachable: public host names of the reverse proxy, and published ports. Facts for the planner."""
from __future__ import annotations

import dataclasses
import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import yaml

from .config import ExposureSettings
from .models import Target, TargetKind
from .host import HostAccess

log = logging.getLogger(__name__)
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")


# A host matcher of a Traefik rule: Host(`a`) or Host(`a`, `b`).
HOST_MATCHER = re.compile(r"Host\(([^)]*)\)")
HOST_NAME = re.compile(r"`([^`]+)`")
# The host part of an upstream URL that means the Docker host: its ports are the published ports.
DOCKER_HOST_NAMES = frozenset({"host.docker.internal", "localhost", "127.0.0.1"})


@dataclass(frozen=True)
class ProxyRoutes:
    """The public host names of the reverse proxy, by the target of each route."""

    by_port: dict[str, list[str]] = field(default_factory=dict)  # a published port of the host: {"8065": [...]}
    by_container: dict[str, list[str]] = field(default_factory=dict)  # a container in a Docker network


def _mapping(value: object) -> dict[str, object]:
    """``value`` as a mapping with text keys, else an empty mapping."""
    if not isinstance(value, dict):
        return {}
    return {str(key): item for key, item in value.items()}


def _hosts(rule: str) -> list[str]:
    """Each host name of the Host matchers of a Traefik rule. Other matchers, e.g. PathPrefix, do not count."""
    return [name for matcher in HOST_MATCHER.findall(rule) for name in HOST_NAME.findall(matcher)]


def _upstreams(service: dict[str, object]) -> list[tuple[str, str]]:
    """The (host, port) of each server of a Traefik service. A URL with no port gives the port of its scheme."""
    servers = _mapping(service.get("loadBalancer")).get("servers")
    found: list[tuple[str, str]] = []
    for server in servers if isinstance(servers, list) else []:
        url = _mapping(server).get("url")
        if not isinstance(url, str):
            continue
        parts = urlsplit(url)
        try:
            port = parts.port
        except ValueError:
            continue
        if parts.hostname is None:
            continue
        found.append((parts.hostname, str(port if port is not None else 443 if parts.scheme == "https" else 80)))
    return found


def traefik_routes(text: str) -> ProxyRoutes:
    """The public host names of each target in a dynamic configuration file of Traefik, in YAML.

    A host counts as public if any router for it reaches a service, also when a middleware limits a path.
    """
    try:
        raw: object = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        log.warning("exposure: the route file of Traefik is not valid YAML: %s", exc)
        return ProxyRoutes()
    http = _mapping(_mapping(raw).get("http"))
    services = _mapping(http.get("services"))
    routes = ProxyRoutes()
    for router in _mapping(http.get("routers")).values():
        fields = _mapping(router)
        rule, service_name = fields.get("rule"), fields.get("service")
        if not isinstance(rule, str) or not isinstance(service_name, str):
            continue
        for upstream_host, port in _upstreams(_mapping(services.get(service_name))):
            table = routes.by_port if upstream_host in DOCKER_HOST_NAMES else routes.by_container
            key = port if upstream_host in DOCKER_HOST_NAMES else upstream_host
            for name in _hosts(rule):
                if name not in table.setdefault(key, []):
                    table[key].append(name)
    return routes


def describe(target: Target, routes: ProxyRoutes) -> str:
    """One line: e.g. "public via the reverse proxy: a.example.org; port 4096 on all interfaces (LAN)"."""
    if target.kind is TargetKind.HOST:
        return "the Docker host"
    parts: list[str] = []
    public = [name for container in target.containers for name in routes.by_container.get(container, [])]
    for port in target.ports:
        if port == "host network":
            parts.append("host network: each port of the process is on the host")
            continue
        ip, _, number = port.rpartition(":")
        public += routes.by_port.get(number, [])
        if ip in ("0.0.0.0", "::", "[::]"):
            parts.append(f"port {number} on all interfaces (LAN)")
        elif ip.startswith("127.") or ip == "::1":
            parts.append(f"port {number} on localhost only")
        else:
            parts.append(f"port {number} on {ip} (Docker bridge)")
    if public:
        parts.insert(0, "public via the reverse proxy: " + ", ".join(sorted(set(public))))
    return "; ".join(dict.fromkeys(parts)) or "no published port"


def annotate(targets: list[Target], host: HostAccess, settings: ExposureSettings) -> list[Target]:
    """The targets with their exposure. Without the route file of Traefik, only the ports count."""
    routes = ProxyRoutes()
    if settings.traefik_container and SAFE_NAME.match(settings.traefik_container):
        result = host.read_container_file(settings.traefik_container, settings.traefik_routes)
        if result.ok:
            routes = traefik_routes(result.stdout)
        else:
            log.warning("exposure: cannot read the route file of Traefik: %s", result.tail(2))
    return [dataclasses.replace(target, exposure=describe(target, routes)) for target in targets]
