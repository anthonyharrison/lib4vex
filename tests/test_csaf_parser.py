# Copyright (C) 2026 Priyum Deb
# SPDX-License-Identifier: Apache-2.0

import json
from pathlib import Path

from lib4vex.parser import VEXParser


def test_parse_example_csaf_normalizes_products_and_preserves_impact_and_action():
    example = Path(__file__).resolve().parent.parent / "examples/CSAF/acme_1.0_vex.json"
    parser = VEXParser(vex_type="csaf")
    parser.parse(str(example))

    vulns = parser.get_vulnerabilities()
    assert len(vulns) == 3

    by_id = {v["id"]: v for v in vulns}

    # CVE-2024-6789 has both impact and action, and product_status without flags
    v1 = by_id["CVE-2024-6789"]
    assert v1["status"] == "known_affected"
    assert v1["Product"] == "CSAFPID_0001"
    assert v1["product"] == "ACME-Infusion"
    assert v1["release"] == "1.0"
    assert v1["vendor"] == "APH_Division"
    assert v1["purl"] == "pkg:generic/APH_Division/ACME-Infusion@1.0"
    assert (
        v1["impact"]
        == "The payload could be manipulated leading to a DDOS attack on the product."
    )
    assert v1["action"] == "Upgrade to version 6.0.2."
    assert v1["remediation"] == "vendor_fix"

    # CVE-2023-12345 has flags with justification
    v2 = by_id["CVE-2023-12345"]
    assert v2["status"] == "known_not_affected"
    assert v2["Product"] == "CSAFPID_0001"
    assert v2["purl"] == "pkg:generic/APH_Division/ACME-Infusion@1.0"
    assert v2["justification"] == "vulnerable_code_not_in_execute_path"

    # CVE-2024-1234 has only product_status (no flags/threats/remediations)
    v3 = by_id["CVE-2024-1234"]
    assert v3["status"] == "under_investigation"
    assert v3["Product"] == "CSAFPID_0001"
    assert v3["purl"] == "pkg:generic/APH_Division/ACME-Infusion@1.0"


def test_parse_csaf_multi_product_and_explicit_purl(tmp_path):
    doc = {
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "title": "Multi-product VEX",
            "publisher": {
                "category": "vendor",
                "name": "ExampleOrg",
                "namespace": "https://example.org",
            },
            "tracking": {
                "id": "EXAMPLE-VEX-1",
                "status": "final",
                "version": "1",
                "initial_release_date": "2026-01-01T00:00:00Z",
                "current_release_date": "2026-01-01T00:00:00Z",
            },
        },
        "product_tree": {
            "branches": [
                {
                    "category": "vendor",
                    "name": "haxx",
                    "branches": [
                        {
                            "category": "product_name",
                            "name": "curl",
                            "branches": [
                                {
                                    "category": "product_version",
                                    "name": "7.34.0",
                                    "product": {
                                        "name": "haxx curl 7.34.0",
                                        "product_id": "PID-CURL",
                                        "product_identification_helper": {
                                            "purl": "pkg:generic/haxx/curl@7.34.0"
                                        },
                                    },
                                }
                            ],
                        }
                    ],
                },
                {
                    "category": "vendor",
                    "name": "openssl",
                    "branches": [
                        {
                            "category": "product_name",
                            "name": "openssl",
                            "branches": [
                                {
                                    "category": "product_version",
                                    "name": "1.1.1",
                                    "product": {
                                        "name": "openssl 1.1.1",
                                        "product_id": "PID-OPENSSL",
                                    },
                                }
                            ],
                        }
                    ],
                },
            ]
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2024-9999",
                "product_status": {
                    "known_affected": ["PID-CURL"],
                    "known_not_affected": ["PID-OPENSSL"],
                },
                "threats": [
                    {
                        "category": "impact",
                        "details": "Buffer overflow in curl HTTP parser.",
                        "product_ids": ["PID-CURL"],
                    }
                ],
                "remediations": [
                    {
                        "category": "vendor_fix",
                        "details": "Upgrade curl to 8.0.0.",
                        "product_ids": ["PID-CURL"],
                    }
                ],
                "flags": [
                    {
                        "date": "2026-01-01T00:00:00Z",
                        "label": "component_not_present",
                        "product_ids": ["PID-OPENSSL"],
                    }
                ],
            }
        ],
    }

    csaf_file = tmp_path / "multi.json"
    csaf_file.write_text(json.dumps(doc), encoding="utf-8")

    parser = VEXParser(vex_type="auto")
    parser.parse(str(csaf_file))
    assert parser.get_type() == "csaf"

    vulns = parser.get_vulnerabilities()
    assert len(vulns) == 2

    by_pid = {v["Product"]: v for v in vulns}

    curl_vuln = by_pid["PID-CURL"]
    assert curl_vuln["status"] == "known_affected"
    assert curl_vuln["vendor"] == "haxx"
    assert curl_vuln["product"] == "curl"
    assert curl_vuln["release"] == "7.34.0"
    assert curl_vuln["purl"] == "pkg:generic/haxx/curl@7.34.0"
    assert curl_vuln["impact"] == "Buffer overflow in curl HTTP parser."
    assert curl_vuln["action"] == "Upgrade curl to 8.0.0."
    assert curl_vuln["remediation"] == "vendor_fix"
    assert "justification" not in curl_vuln

    openssl_vuln = by_pid["PID-OPENSSL"]
    assert openssl_vuln["status"] == "known_not_affected"
    assert openssl_vuln["vendor"] == "openssl"
    assert openssl_vuln["product"] == "openssl"
    assert openssl_vuln["release"] == "1.1.1"
    assert openssl_vuln["purl"] == "pkg:generic/openssl/openssl@1.1.1"
    assert openssl_vuln["justification"] == "component_not_present"
    assert "impact" not in openssl_vuln
    assert "action" not in openssl_vuln


def test_csaf_generate_and_parse_roundtrip(tmp_path):
    from lib4sbom.data.vulnerability import Vulnerability

    from lib4vex.generator import VEXGenerator

    vexgen = VEXGenerator(vex_type="csaf", author="ExampleVendor")
    vexgen.set_product(name="ExampleApp", release="2.0")

    vuln = Vulnerability(validation="csaf")
    vuln.initialise()
    vuln.set_name("ExampleApp")
    vuln.set_release("2.0")
    vuln.set_id("CVE-2021-3449")
    vuln.set_description("Sample CSAF vulnerability")
    vuln.set_status("known_not_affected")
    vuln.set_justification("vulnerable_code_not_in_execute_path")
    vuln.set_comment("Feature disabled in build")

    out_file = tmp_path / "roundtrip_csaf.json"
    vexgen.generate(
        project_name="ExampleApp",
        vex_data=[vuln.get_vulnerability()],
        metadata={"id": "EXAMPLE-2.0-VEX", "supplier": "ExampleVendor"},
        filename=str(out_file),
    )

    parser = VEXParser(vex_type="csaf")
    parser.parse(str(out_file))
    vulns = parser.get_vulnerabilities()
    assert len(vulns) == 1
    parsed = vulns[0]
    assert parsed["id"] == "CVE-2021-3449"
    assert parsed["status"] == "known_not_affected"
    assert parsed["vendor"] == "ExampleVendor"
    assert parsed["product"] == "ExampleApp"
    assert parsed["release"] == "2.0"
    assert parsed["purl"] == "pkg:generic/ExampleVendor/ExampleApp@2.0"
    assert parsed["justification"] == "vulnerable_code_not_in_execute_path"
    assert parsed["impact"] == "Feature disabled in build"
