# Copyright (C) 2026 PrashleshPratapSingh
# SPDX-License-Identifier: Apache-2.0

from lib4sbom.data.vulnerability import Vulnerability

from lib4vex.generator import VEXGenerator


def make_vulnerability(
    cid, name, release, vendor, status="known_affected", comment=None, affects=None
):
    vulnerability = Vulnerability()
    vulnerability.set_id(cid)
    vulnerability.set_name(name)
    vulnerability.set_release(release)
    vulnerability.set_value("vendor", vendor)
    vulnerability.set_status(status)
    if comment is not None:
        vulnerability.set_comment(comment)
    if affects is not None:
        vulnerability.set_value("affects", affects)
    return vulnerability.get_vulnerability()


def generate(vex_type, vulnerabilities, metadata=None):
    generator = VEXGenerator(vex_type=vex_type, author="Test Author")
    generator.set_product("Demo", "1.0")
    generator.generate(
        project_name="Demo",
        vex_data=[dict(v) for v in vulnerabilities],
        metadata=metadata or {},
        filename="",
        send_to_output=False,
    )
    return generator.vex.get_document()


def test_csaf_title_is_not_empty_without_metadata_title():
    document = generate(
        "csaf", [make_vulnerability("CVE-2021-22876", "coreutils", "8.32", "gnu")]
    )
    assert document["document"]["title"]


def test_csaf_title_uses_metadata_title_when_provided():
    document = generate(
        "csaf",
        [make_vulnerability("CVE-2021-22876", "coreutils", "8.32", "gnu")],
        metadata={"title": "My VEX Title"},
    )
    assert document["document"]["title"] == "My VEX Title"


def test_csaf_no_empty_threat_details():
    document = generate(
        "csaf",
        [
            make_vulnerability(
                "CVE-2021-22876", "coreutils", "8.32", "gnu", comment=""
            ),
            make_vulnerability(
                "CVE-2023-44487", "openssl", "3.0.0", "openssl", comment="Rebuild"
            ),
        ],
    )
    for vulnerability in document["vulnerabilities"]:
        for threat in vulnerability.get("threats", []):
            assert threat["details"]


def test_csaf_duplicate_vulnerability_is_not_repeated():
    vulnerability = make_vulnerability(
        "CVE-2021-22876", "coreutils", "8.32", "gnu", comment="Rebuild"
    )
    document = generate("csaf", [vulnerability, dict(vulnerability)])
    cves = [v["cve"] for v in document["vulnerabilities"]]
    assert cves == ["CVE-2021-22876"]


def test_cyclonedx_components_resolve_affects_refs():
    affects = [{"ref": "urn:cbt:1/gnu#coreutils:8.32", "version": "8.32"}]
    document = generate(
        "cyclonedx",
        [
            make_vulnerability(
                "CVE-2021-22876", "coreutils", "8.32", "gnu", affects=affects
            )
        ],
    )
    component_refs = {
        component["bom-ref"] for component in document.get("components", [])
    }
    assert "urn:cbt:1/gnu#coreutils:8.32" in component_refs
    for vulnerability in document["vulnerabilities"]:
        for affected in vulnerability.get("affects", []):
            assert affected["ref"] in component_refs


def test_openvex_timestamp_has_utc_offset():
    document = generate(
        "openvex", [make_vulnerability("CVE-2021-22876", "coreutils", "8.32", "gnu")]
    )
    assert document["timestamp"].endswith("Z")
