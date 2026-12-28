"""The configuration of the service: config.yaml in the configuration folder, and the folders of the process."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from .jsonutil import as_dict, as_int, as_str, opt_str, str_list

APP_FOLDER = Path("maya_cve_scanner")
CONFIG_FILE = "config.yaml"
REBOOT_TIME = "03:00"  # the default of reboot_time
HOSTOPS_SOCKET = "/run/maya/hostops.sock"  # the default of docker.hostops


class ConfigError(ValueError):
    """The configuration is not valid."""


@dataclass(frozen=True)
class Folders:
    """The folders of the process, and the host folders for the Trivy container."""

    config: Path
    data: Path
    state: Path
    cache: Path
    trivy_cache: str  # the host folder of the Trivy cache; the scanner container does not mount it

    @staticmethod
    def from_env(env: dict[str, str]) -> Folders:
        home = Path(env.get("HOME", "/tmp"))

        def xdg(variable: str, default: str) -> Path:
            return Path(env.get(variable) or home / default) / APP_FOLDER

        cache = xdg("XDG_CACHE_HOME", ".cache")
        return Folders(
            config=xdg("XDG_CONFIG_HOME", ".config"),
            data=xdg("XDG_DATA_HOME", ".local/share"),
            state=xdg("XDG_STATE_HOME", ".local/state"),
            cache=cache,
            trivy_cache=env.get("MAYA_CVE_SCANNER_TRIVY_CACHE_DIR", f"{cache}-trivy"),
        )


@dataclass(frozen=True)
class TrivySettings:
    image: str
    timeout: str
    hidden_paths: tuple[str, ...]


@dataclass(frozen=True)
class MattermostSettings:
    base_url: str  # the REST API of Mattermost, as the service reaches it
    callback_url: str  # the URL of the action listener, as Mattermost reaches it
    channel: str  # team:channel, e.g. home-ops:security-alerts
    token_secret: str  # the name of the secret in credentials.secrets: the access token of the bot
    mention_on_critical: str = "all"  # mentioned when a scan finds a new critical fix that is not automatic


@dataclass(frozen=True)
class DockerSettings:
    """Docker and the host: the service reaches them only through the host operation service hostops."""

    aio_mastercontainer: str  # the manual steps of the Nextcloud AIO update name it
    aio_image_prefix: str
    hostops: str = HOSTOPS_SOCKET  # the socket of hostops in the container


@dataclass(frozen=True)
class LocalImage:
    """An own image: the folder of its project in the workspace and its folder in the deployment project."""

    project_folder: str  # e.g. projects/<group>/<project>
    deploy_folder: str  # e.g. <project>
    dockerfile: str = "Dockerfile"  # the Dockerfile in the project folder, e.g. components/broker_service/Dockerfile


@dataclass(frozen=True)
class DeploymentSettings:
    """The deployment project of the host. The manual steps use it."""

    workspace_folder: str  # the deployment project in the workspace, e.g. projects/deployment_<host>
    host_clone: str  # the clone on the host, e.g. /home/<user>/repos/deployment_<host>
    host_name: str  # the name of the host in the steps
    local_images: dict[str, LocalImage]  # by the last part of the image repository


@dataclass(frozen=True)
class LimitSettings:
    approve: int  # the most fixes that wait for an approval at a time
    manual: int  # the most manual fixes that wait for a person at a time


@dataclass(frozen=True)
class SecretRef:
    """Where a secret is: its system and key in the vault, and the environment variable of the environment source."""

    system: str
    key: str
    env: str | None


@dataclass(frozen=True)
class Credentials:
    """The secrets of the service in the credential store of maya-creds."""

    vault: str
    socket: str  # the socket of the credential daemon; empty: no credential daemon
    secrets: dict[str, SecretRef]  # by the name of the secret, e.g. mattermost_token


@dataclass(frozen=True)
class Settings:
    schedule: tuple[int, int] | None  # hour, minute in the local time of the host; None: no daily scan
    reboot_time: tuple[int, int]  # hour, minute in the local time of the host: the time of a scheduled reboot
    dry_run: bool  # only from scan --dry-run: the run makes dry fixes, which run no command
    approvers: tuple[str, ...]  # the Mattermost user names that can approve
    listen_host: str
    listen_port: int
    log_level: str
    mattermost: MattermostSettings
    trivy: TrivySettings
    docker: DockerSettings
    deployment: DeploymentSettings
    credentials: Credentials
    limits: LimitSettings = LimitSettings(approve=20, manual=20)


_TIME = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_PATH = re.compile(r"^/[A-Za-z0-9._/-]*$")
_CHANNEL = re.compile(r"^[a-z0-9_-]+:[a-z0-9_-]+$")


def _time(value: str, where: str) -> tuple[int, int]:
    match = _TIME.match(value)
    if match is None:
        raise ConfigError(f"{where}: expected HH:MM")
    return int(match.group(1)), int(match.group(2))


def _mention(value: str) -> str:
    """A user name or a group, without @, e.g. all or nestor. Empty: no mention."""
    name = value.removeprefix("@")
    if name and not re.match(r"^[a-z0-9._-]+$", name):
        raise ConfigError("mattermost.mention_on_critical: expected a user name or a group, e.g. all")
    return name


def _channel(value: str) -> str:
    if not _CHANNEL.match(value):
        raise ConfigError("mattermost.channel: expected team:channel, e.g. home-ops:security-alerts")
    return value


def _credentials(raw: dict[str, object]) -> Credentials:
    secrets: dict[str, SecretRef] = {}
    for name, raw_ref in as_dict(raw.get("secrets"), "credentials.secrets").items():
        ref = as_dict(raw_ref, f"credentials.secrets.{name}")
        secrets[name] = SecretRef(system=as_str(ref.get("system"), f"credentials.secrets.{name}.system"),
                                  key=as_str(ref.get("key"), f"credentials.secrets.{name}.key"),
                                  env=opt_str(ref.get("env"), f"credentials.secrets.{name}.env"))
    return Credentials(vault=as_str(raw.get("vault"), "credentials.vault"),
                       socket=as_str(raw.get("socket", ""), "credentials.socket"), secrets=secrets)


_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")


def parse(raw: object) -> Settings:
    """The settings from the parsed YAML."""
    try:
        root = as_dict(raw, "config")
        schedule = as_str(root.get("schedule", "off"), "schedule")
        listen = as_dict(root.get("listen", {}), "listen")
        mm = as_dict(root.get("mattermost"), "mattermost")
        trivy = as_dict(root.get("trivy"), "trivy")
        docker = as_dict(root.get("docker", {}), "docker")
        deployment = as_dict(root.get("deployment"), "deployment")
        local_images: dict[str, LocalImage] = {}
        for name, raw_image in as_dict(deployment.get("local_images", {}), "deployment.local_images").items():
            image = as_dict(raw_image, f"deployment.local_images.{name}")
            local_images[name] = LocalImage(
                project_folder=as_str(image.get("project_folder"), f"deployment.local_images.{name}.project_folder"),
                deploy_folder=as_str(image.get("deploy_folder"), f"deployment.local_images.{name}.deploy_folder"),
                dockerfile=as_str(image.get("dockerfile", "Dockerfile"), f"deployment.local_images.{name}.dockerfile"),
            )
        hidden = tuple(str_list(trivy.get("hidden_paths", []), "trivy.hidden_paths"))
        for path in hidden:
            if not _PATH.match(path) or path == "/":
                raise ConfigError(f"trivy.hidden_paths: not a valid absolute path: {path!r}")
        raw_limits = as_dict(root.get("limits", {}), "limits")
        limits = LimitSettings(approve=as_int(raw_limits.get("approve", 20), "limits.approve"),
                               manual=as_int(raw_limits.get("manual", 20), "limits.manual"))
        if limits.approve < 1 or limits.manual < 1:
            raise ConfigError("limits: give at least 1")
        approvers = tuple(str_list(root.get("approvers"), "approvers"))
        if not approvers:
            raise ConfigError("approvers: give at least one Mattermost user name")
        settings = Settings(
            schedule=_time(value=schedule, where="schedule") if schedule != "off" else None,
            reboot_time=_time(value=as_str(root.get("reboot_time", REBOOT_TIME), "reboot_time"), where="reboot_time"),
            dry_run=False,
            approvers=approvers,
            listen_host=as_str(listen.get("host", "0.0.0.0"), "listen.host"),
            listen_port=as_int(listen.get("port", 8080), "listen.port"),
            log_level=as_str(root.get("log_level", "INFO"), "log_level"),
            mattermost=MattermostSettings(
                base_url=as_str(mm.get("base_url"), "mattermost.base_url").rstrip("/"),
                callback_url=as_str(mm.get("callback_url"), "mattermost.callback_url"),
                channel=_channel(as_str(mm.get("channel"), "mattermost.channel")),
                token_secret=as_str(mm.get("token_secret", "mattermost_token"), "mattermost.token_secret"),
                mention_on_critical=_mention(as_str(mm.get("mention_on_critical", "all"),
                                                    "mattermost.mention_on_critical")),
            ),
            trivy=TrivySettings(
                image=as_str(trivy.get("image"), "trivy.image"),
                timeout=as_str(trivy.get("timeout", "30m"), "trivy.timeout"),
                hidden_paths=hidden,
            ),
            docker=DockerSettings(
                aio_mastercontainer=as_str(docker.get("aio_mastercontainer", "nextcloud-aio-mastercontainer"),
                                           "docker.aio_mastercontainer"),
                aio_image_prefix=as_str(docker.get("aio_image_prefix", "ghcr.io/nextcloud-releases/"),
                                        "docker.aio_image_prefix"),
                hostops=as_str(docker.get("hostops", HOSTOPS_SOCKET), "docker.hostops"),
            ),
            deployment=DeploymentSettings(
                workspace_folder=as_str(deployment.get("workspace_folder"), "deployment.workspace_folder"),
                host_clone=as_str(deployment.get("host_clone"), "deployment.host_clone"),
                host_name=as_str(deployment.get("host_name", "the host"), "deployment.host_name"),
                local_images=local_images,
            ),
            credentials=_credentials(as_dict(root.get("credentials"), "credentials")),
            limits=limits,
        )
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    if not _PATH.match(settings.docker.hostops):
        raise ConfigError(f"docker.hostops: give the absolute path of the hostops socket, not "
                          f"{settings.docker.hostops!r}; the service has no Docker CLI")
    if not _PATH.match(settings.deployment.host_clone):
        raise ConfigError(f"deployment: not a valid absolute path: {settings.deployment.host_clone!r}")
    if settings.credentials.socket and not _PATH.match(settings.credentials.socket):
        raise ConfigError(f"credentials.socket: give an absolute path, not {settings.credentials.socket!r}")
    if settings.mattermost.token_secret not in settings.credentials.secrets:
        raise ConfigError(f"credentials.secrets: the secret {settings.mattermost.token_secret} is missing")
    if not _DIGEST.search(settings.trivy.image):
        raise ConfigError("trivy.image: pin the image with its digest, e.g. aquasec/trivy:0.76.2@sha256:...")
    return settings


def load(folders: Folders) -> Settings:
    path = folders.config / CONFIG_FILE
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    try:
        raw: object = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    return parse(raw)


def environment() -> dict[str, str]:
    return dict(os.environ)
