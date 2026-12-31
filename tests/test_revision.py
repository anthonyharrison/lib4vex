# Copyright (C) 2026 Daniyar Abikenov
# SPDX-License-Identifier: Apache-2.0

import json

import pytest
from lib4sbom.data.vulnerability import Vulnerability

from lib4vex.generator import VEXGenerator


def generate(vex_type, filename, cve, **kwargs):
    status = {"csaf": "known_affected", "cyclonedx": "exploitable"}
    vulnerability = Vulnerability(validation=vex_type)
    vulnerability.initialise()
    vulnerability.set_id(cve)
    vulnerability.set_name("component")
    vulnerability.set_release("1.0")
    vulnerability.set_status(status.get(vex_type, "affected"))
    generator = VEXGenerator(vex_type=vex_type, author="Test Author")
    generator.set_product("Demo", "1.0")
    generator.generate(
        project_name="Demo",
        vex_data=[vulnerability.get_vulnerability()],
        metadata={"revision_reason": f"Add {cve}"},
        filename=str(filename),
        **kwargs,
    )
    return json.loads(filename.read_text())


def revisions(vex_type, document):
    """Return the document version and the text of each revision record."""
    if vex_type == "csaf":
        tracking = document["document"]["tracking"]
        history = tracking["revision_history"]
        # The latest record has to match the document version
        assert history[-1]["number"] == tracking["version"]
        return int(tracking["version"]), [r["summary"] for r in history]
    if vex_type == "cyclonedx":
        properties = document["metadata"]["properties"]
        return document["version"], [
            p["value"] for p in properties if p["name"].startswith("Revision_")
        ]
    return document["version"], None


@pytest.mark.parametrize("vex_type", ["openvex", "cyclonedx", "csaf", "spdx"])
def test_update_without_revision(tmp_path, vex_type):
    vex_file = tmp_path / "vex.json"
    # A new document has an initial revision even if revisions are disabled
    first = generate(vex_type, vex_file, "CVE-2024-0001", revision=False)
    second = generate(vex_type, vex_file, "CVE-2024-0002", revision=False)

    assert [f.name for f in tmp_path.iterdir()] == ["vex.json"]
    assert "CVE-2024-0002" in json.dumps(second)
    if vex_type != "spdx":  # has no document version
        assert revisions(vex_type, second) == revisions(vex_type, first)
        assert revisions(vex_type, first)[0] == 1
        # Existing vulnerabilities are still kept
        assert "CVE-2024-0001" in json.dumps(second)


@pytest.mark.parametrize("vex_type", ["openvex", "cyclonedx", "csaf"])
def test_update_with_revision_by_default(tmp_path, vex_type):
    vex_file = tmp_path / "vex.json"
    generate(vex_type, vex_file, "CVE-2024-0001")
    second = generate(vex_type, vex_file, "CVE-2024-0002")
    assert sorted(f.name for f in tmp_path.iterdir()) == ["1_vex.json", "vex.json"]
    assert revisions(vex_type, second)[0] == 2

    # The existing history is kept when a later update has no revision
    third = generate(vex_type, vex_file, "CVE-2024-0003", revision=False)
    assert revisions(vex_type, third) == revisions(vex_type, second)
    assert sorted(f.name for f in tmp_path.iterdir()) == ["1_vex.json", "vex.json"]
