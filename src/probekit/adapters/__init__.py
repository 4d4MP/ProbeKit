from probekit.adapters.base import Adapter, AdapterError, AdapterEvent
from probekit.adapters.dummy import DummyAdapter
from probekit.adapters.nmap import NmapAdapter

_REGISTRY: dict[str, Adapter] = {}


def register_adapter(adapter: Adapter) -> None:
    _REGISTRY[adapter.id] = adapter


def get_adapter(adapter_id: str) -> Adapter:
    if not _REGISTRY:
        _register_defaults()
    if adapter_id not in _REGISTRY:
        raise AdapterError(f"Adapter '{adapter_id}' is not registered")
    return _REGISTRY[adapter_id]


def _register_defaults() -> None:
    register_adapter(DummyAdapter())
    register_adapter(NmapAdapter())


__all__ = ["Adapter", "AdapterError", "AdapterEvent", "get_adapter", "register_adapter"]
