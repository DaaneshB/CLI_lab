"""Loads and represents the bundled catalog of lab targets.

The catalog is a small, hand-maintained YAML file (labctl/data/catalog.yaml)
describing each target: its name, the Docker image to run, port mappings,
and a short description. Keeping this as a flat data file (rather than a
database) is deliberate for v0.1 -- there's nothing here that needs to be
mutated at runtime, so a file you can read and edit directly is simpler
than a migration-having database would be.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

import yaml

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
        """The Docker container name labctl uses for this target.

        Prefixed so labctl can find its own containers with `docker ps
        --filter name=labctl-` without accidentally touching unrelated
        containers on the user's machine.
        """
        return f"labctl-{self.name}"


class CatalogError(Exception):
    """Raised when the catalog file is missing or malformed."""


def load_catalog(path: Path | None = None) -> dict[str, Target]:
    """Load the target catalog from YAML into a name -> Target mapping."""
    catalog_path = path or DEFAULT_CATALOG_PATH
    if not catalog_path.exists():
        raise CatalogError(f"Catalog file not found: {catalog_path}")

    with catalog_path.open(encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}

    if not isinstance(raw, dict):
        raise CatalogError(f"Catalog file must be a mapping at the top level: {catalog_path}")

    targets_raw = raw.get("targets")
    if not targets_raw:
        raise CatalogError(f"Catalog file has no 'targets' entries: {catalog_path}")

    targets: dict[str, Target] = {}
    for entry in targets_raw:
        try:
            name = entry["name"]
            if name in targets:
                raise CatalogError(f"Duplicate target name in catalog: {name!r}")
            targets[name] = Target(
                name=name,
                image=entry["image"],
                description=entry.get("description", ""),
                ports={int(k): int(v) for k, v in entry.get("ports", {}).items()},
                notes=entry.get("notes", ""),
            )
        except KeyError as exc:
            raise CatalogError(f"Catalog entry missing required field {exc}: {entry}") from exc
        except (AttributeError, TypeError, ValueError) as exc:
            raise CatalogError(f"Catalog entry is malformed: {entry} ({exc})") from exc

    return targets
