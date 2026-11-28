import json
from pathlib import Path
import pytest
from vibesec.reporters.cyclonedx import generate_cyclonedx_sbom


def test_generate_cyclonedx_sbom_structure(tmp_path: Path):
    # Setup mock files
    req_file = tmp_path / "requirements.txt"
    req_file.write_text("requests==2.31.0\nfastapi==0.110.0\n", encoding="utf-8")

    pkg_file = tmp_path / "package.json"
    pkg_file.write_text(
        json.dumps({
            "name": "claracare-frontend",
            "dependencies": {
                "react": "^18.2.0",
                "axios": "1.6.0"
            }
        }),
        encoding="utf-8",
    )

    cargo_file = tmp_path / "Cargo.lock"
    cargo_file.write_text(
        """version = 3
[[package]]
name = "serde"
version = "1.0.197"
""",
        encoding="utf-8",
    )

    go_file = tmp_path / "go.mod"
    go_file.write_text(
        """module example.com/app
go 1.22
require (
    github.com/gin-gonic/gin v1.9.1
)
""",
        encoding="utf-8",
    )

    out_file = tmp_path / "sbom.cyclonedx.json"
    raw_json = generate_cyclonedx_sbom(
        target_dir=tmp_path,
        output_path=out_file,
        project_name="test-project",
        project_version="1.0.0",
    )

    assert out_file.exists()
    sbom = json.loads(raw_json) if isinstance(raw_json, str) else raw_json

    # CycloneDX 1.5 standard compliance
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["serialNumber"].startswith("urn:uuid:")
    assert sbom["version"] == 1

    # Metadata
    metadata = sbom["metadata"]
    assert metadata["component"]["name"] == "test-project"
    assert metadata["component"]["version"] == "1.0.0"
    assert metadata["component"]["type"] == "application"

    properties = {p["name"]: p["value"] for p in metadata.get("properties", [])}
    assert properties.get("cybereiche:compliance:nis2") == "true"
    assert properties.get("cybereiche:compliance:iec62304") == "true"

    # Components
    components = sbom["components"]
    assert len(components) >= 4

    purls = {c["purl"]: c for c in components}
    assert "pkg:pypi/requests@2.31.0" in purls
    assert "pkg:pypi/fastapi@0.110.0" in purls
    assert "pkg:npm/react@18.2.0" in purls
    assert "pkg:npm/axios@1.6.0" in purls
    assert "pkg:cargo/serde@1.0.197" in purls
    assert "pkg:golang/github.com/gin-gonic/gin@1.9.1" in purls

    for c in components:
        assert "name" in c
        assert "version" in c
        assert "purl" in c
        assert "hashes" in c
        assert len(c["hashes"]) > 0
        assert c["hashes"][0]["alg"] == "SHA-256"
        assert len(c["hashes"][0]["content"]) == 64
