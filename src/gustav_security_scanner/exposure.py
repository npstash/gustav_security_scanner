"""How each target is reachable: public host names of the reverse proxy, and published ports. Facts for the planner."""
from __future__ import annotations

import dataclasses
import ipaddress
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


# A host matcher of a Traefik rule: Host(`a`) or Host(`a`, `b`). A "!" before it negates it.
HOST_MATCHER = re.compile(r"(!\s*)?\bHost\(([^)]*)\)")
# A host name in backticks or in double quotes.
HOST_NAME = re.compile(r"`([^`]+)`|\"([^\"]+)\"")
# The host part of an upstream URL that means the Docker host: its ports are the published ports.
DOCKER_HOST_NAMES = frozenset({"host.docker.internal", "localhost"})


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
    """Each host name of the Host matchers of a Traefik rule.

    A negated Host matcher and the other matchers, e.g. PathPrefix or HostRegexp, do not count.
    """
    names: list[str] = []
    for negation, arguments in HOST_MATCHER.findall(rule):
        if negation:
            continue
        names += [backticks or quotes for backticks, quotes in HOST_NAME.findall(arguments)]
    return names


def _is_docker_host(host: str) -> bool:
    """Tell if the host of an upstream URL is the Docker host: a name of the host, or an IP address."""
    if host.rstrip(".") in DOCKER_HOST_NAMES:
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _upstreams(name: str, service: dict[str, object]) -> list[tuple[str, str]]:
    """The (host, port) of each server of the Traefik service ``name``. A URL with no port gives the port of its scheme.

    A service without load balancer servers, e.g. a weighted or a mirroring service, gives a warning.
    """
    servers = _mapping(service.get("loadBalancer")).get("servers")
    if not isinstance(servers, list):
        log.warning("exposure: the Traefik service %s has no load balancer servers; its targets are not known", name)
        return []
    found: list[tuple[str, str]] = []
    for server in servers:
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
    for router_name, router in _mapping(http.get("routers")).items():
        fields = _mapping(router)
        rule, service_name = fields.get("rule"), fields.get("service")
        if not isinstance(rule, str) or not isinstance(service_name, str):
            continue
        service_name = service_name.partition("@")[0]        # "name@file": the name without the provider
        if service_name not in services:
            continue
        upstreams = _upstreams(name=service_name, service=_mapping(services[service_name]))
        names = _hosts(rule)
        if upstreams and not names:
            log.warning("exposure: the Traefik router %s reaches a service, but its host names are not known", router_name)
        for upstream_host, port in upstreams:
            docker_host = _is_docker_host(upstream_host)
            table = routes.by_port if docker_host else routes.by_container
            key = port if docker_host else upstream_host
            for name in names:
                if name not in table.setdefault(key, []):
                    table[key].append(name)
    return routes


def describe(target: Target, routes: ProxyRoutes) -> str:
    """One line: e.g. "public via the reverse proxy: a.example.org; port 4096 on all interfaces (LAN)"."""
    if target.kind is TargetKind.HOST:
        return "the Docker host"
    parts: list[str] = []
    public = [name for container in target.containers for name in routes.by_container.get(container.lower(), [])]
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
        result = host.read_container_file(container=settings.traefik_container, path=settings.traefik_routes)
        if result.ok:
            routes = traefik_routes(text=result.stdout)
        else:
            log.warning("exposure: cannot read the route file of Traefik: %s", result.tail(2))
    return [dataclasses.replace(target, exposure=describe(target=target, routes=routes)) for target in targets]
