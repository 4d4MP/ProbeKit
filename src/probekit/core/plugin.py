from __future__ import annotations

from dataclasses import dataclass
from importlib.machinery import SourceFileLoader
from importlib.util import spec_from_loader, module_from_spec
from pathlib import Path
from types import ModuleType
from typing import Any

import yaml


class PluginError(RuntimeError):
    pass


@dataclass(frozen=True)
class PluginManifest:
    name: str
    version: str
    description: str
    risk: str
    capabilities: list[str]
    entrypoint: str
    signed_by: str | None
    signature: str | None
    path: Path


def load_manifest(path: Path) -> PluginManifest:
    try:
        data = yaml.safe_load(path.read_text())
    except FileNotFoundError as exc:
        raise PluginError(f"Plugin manifest not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise PluginError(f"Invalid plugin.yaml: {exc}") from exc

    if not isinstance(data, dict):
        raise PluginError("plugin.yaml must contain a mapping")

    def require_str(key: str) -> str:
        value = data.get(key)
        if not isinstance(value, str) or not value.strip():
            raise PluginError(f"plugin.yaml missing or invalid '{key}'")
        return value

    def require_list(key: str) -> list[str]:
        value = data.get(key)
        if not isinstance(value, list):
            raise PluginError(f"plugin.yaml '{key}' must be a list")
        return [str(item) for item in value]

    manifest = PluginManifest(
        name=require_str("name"),
        version=require_str("version"),
        description=require_str("description"),
        risk=require_str("risk"),
        capabilities=require_list("capabilities"),
        entrypoint=require_str("entrypoint"),
        signed_by=data.get("signing", {}).get("signed_by"),
        signature=data.get("signing", {}).get("signature"),
        path=path.parent,
    )
    return manifest


def discover_plugins(plugins_dir: Path) -> dict[str, PluginManifest]:
    manifests: dict[str, PluginManifest] = {}
    if not plugins_dir.exists():
        return manifests
    for plugin_dir in plugins_dir.iterdir():
        if not plugin_dir.is_dir():
            continue
        manifest_path = plugin_dir / "plugin.yaml"
        if not manifest_path.exists():
            continue
        manifest = load_manifest(manifest_path)
        manifests[manifest.name] = manifest
    return manifests


def load_entrypoint(manifest: PluginManifest) -> tuple[ModuleType, str]:
    entrypoint = manifest.entrypoint
    if ":" not in entrypoint:
        raise PluginError("entrypoint must be in module.py:func format")
    module_name, func_name = entrypoint.split(":", 1)
    module_path = manifest.path / module_name
    if not module_path.exists():
        raise PluginError(f"Entrypoint module not found: {module_path}")

    loader = SourceFileLoader(f"probekit_plugin_{manifest.name}", str(module_path))
    spec = spec_from_loader(loader.name, loader)
    if spec is None:
        raise PluginError("Unable to load plugin module")
    module = module_from_spec(spec)
    loader.exec_module(module)
    return module, func_name


def get_plugin_runner(manifest: PluginManifest) -> Any:
    module, func_name = load_entrypoint(manifest)
    runner = getattr(module, func_name, None)
    if runner is None:
        raise PluginError(f"Entrypoint function '{func_name}' not found")
    return runner
