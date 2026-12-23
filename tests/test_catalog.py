import pytest

from labctl.catalog import CatalogError, Target, load_catalog


def test_loads_bundled_catalog():
    """The real, shipped catalog.yaml should load without errors and contain the two seed targets."""
    targets = load_catalog()
    assert "juice-shop" in targets
    assert "dvwa" in targets
    assert isinstance(targets["juice-shop"], Target)
    assert targets["juice-shop"].ports == {3000: 3000}


def test_container_name_is_prefixed():
    target = Target(name="juice-shop", image="x", description="", ports={})
    assert target.container_name == "labctl-juice-shop"


def test_missing_catalog_file_raises(tmp_path):
    missing = tmp_path / "does-not-exist.yaml"
    with pytest.raises(CatalogError):
        load_catalog(missing)


def test_empty_catalog_raises(tmp_path):
    empty = tmp_path / "empty.yaml"
    empty.write_text("targets: []\n")
    with pytest.raises(CatalogError):
        load_catalog(empty)


def test_catalog_missing_required_field_raises(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("targets:\n  - name: broken\n")  # missing 'image'
    with pytest.raises(CatalogError):
        load_catalog(bad)


@pytest.mark.parametrize("text", ["targets: [", "targets: 5\n"])
def test_a_broken_file_is_a_catalog_error(tmp_path, text):
    path = tmp_path / "catalog.yaml"
    path.write_text(text)
    with pytest.raises(CatalogError):
        load_catalog(path)


@pytest.mark.parametrize("ports", ["{80: 70000}", "{80: 0}", "{0: 8080}"])
def test_a_port_that_cannot_exist_is_a_catalog_error(tmp_path, ports):
    path = tmp_path / "catalog.yaml"
    path.write_text(f"targets:\n  - {{name: a, image: b, ports: {ports}}}\n")
    with pytest.raises(CatalogError, match="port out of range"):
        load_catalog(path)


def test_a_file_that_is_not_utf8_is_a_catalog_error(tmp_path):
    path = tmp_path / "catalog.yaml"
    path.write_bytes(b"targets: \xff\xfe")
    with pytest.raises(CatalogError):
        load_catalog(path)
