"""Loads the catalog of lab targets, labctl/data/catalog.yaml.

A flat file on purpose: nothing changes it at runtime, and a target is added
by editing it.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

import yaml

from labctl import LabctlError

#: In front of the name of every container labctl starts, and of its network.
PREFIX = "labctl-"

DEFAULT_CATALOG_PATH = Path(__file__).parent / "data" / "catalog.yaml"


@dataclasses.dataclass(frozen=True)
class Target:
    name: str
    image: str
    description: str
    ports: dict[int, int]  # container_port -> host_port
    notes: str = ""

    @property
    def container_name(self) -> str:
        return PREFIX + self.name


class CatalogError(LabctlError):
    """Raised when the catalog file is missing or malformed."""


def load_catalog(path: Path | None = None) -> dict[str, Target]:
    """Load the target catalog from YAML into a name -> Target mapping."""
    catalog_path = path or DEFAULT_CATALOG_PATH
    try:
        raw = yaml.safe_load(catalog_path.read_text(encoding="utf-8")) or {}
    except OSError as exc:
        raise CatalogError(f"Catalog file cannot be read: {exc}") from exc
    except (yaml.YAMLError, ValueError) as exc:  # ValueError: not UTF-8, bad date
        raise CatalogError(f"Catalog file is not valid YAML: {exc}") from exc

    if not isinstance(raw, dict):
        raise CatalogError(f"Catalog file must be a mapping at the top level: {catalog_path}")

    targets_raw = raw.get("targets")
    if not targets_raw:
        raise CatalogError(f"Catalog file has no 'targets' entries: {catalog_path}")

    if not isinstance(targets_raw, list):
        raise CatalogError(f"'targets' must be a list: {catalog_path}")

    targets: dict[str, Target] = {}
    for entry in targets_raw:
        try:
            name, image = entry["name"], entry["image"]
            if not isinstance(name, str) or not isinstance(image, str):
                raise ValueError("name and image must be text")
            if name in targets:
                raise CatalogError(f"Duplicate target name in catalog: {name!r}")
            ports = {int(k): int(v) for k, v in entry.get("ports", {}).items()}
            for port in (*ports, *ports.values()):
                if not 0 < port < 65536:
                    raise ValueError(f"port out of range: {port}")
            targets[name] = Target(
                name=name,
                image=image,
                description=entry.get("description", ""),
                ports=ports,
                notes=entry.get("notes", ""),
            )
        except KeyError as exc:
            raise CatalogError(f"Catalog entry missing required field {exc}: {entry}") from exc
        except (AttributeError, TypeError, ValueError) as exc:
            raise CatalogError(f"Catalog entry is malformed: {entry} ({exc})") from exc

    return targets
