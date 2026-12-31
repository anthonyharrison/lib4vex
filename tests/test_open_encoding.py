# Copyright (C) 2026
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for open() without encoding= on VEX read paths.

Raw UTF-8 input is parsed while builtins.open() is patched to default to
cp1252 (as on Windows / PYTHONUTF8=0). Without encoding="utf-8", open()
decodes the raw UTF-8 bytes as cp1252, silently corrupting non-ASCII text
(mojibake) instead of raising. With encoding="utf-8" the text round-trips
exactly. Patching builtins.open makes this fail without the fix on any OS,
regardless of PYTHONUTF8.
"""
import json
from unittest import mock

from lib4vex.openvex.openvex_parser import OpenVEXParser
from lib4vex.spdx.spdx_parser import SPDXVEXParser

COMMENT = "\u00e9 \u0915"


def _write_raw_utf8(tmp_path, name, doc):
    path = tmp_path / name
    path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return str(path)


_real_open = open


def _cp1252_open(file, mode="r", *args, **kwargs):
    if "b" not in mode:
        kwargs.setdefault("encoding", "cp1252")
    return _real_open(file, mode, *args, **kwargs)


def _force_cp1252():
    return mock.patch("builtins.open", _cp1252_open)


def test_openvex_raw_utf8_action_statement_roundtrips(tmp_path):
    """OpenVEX action_statement with non-ASCII text must round-trip exactly."""
    doc = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.com/vex/CVE-2024-TEST",
        "author": "vendor",
        "role": "vendor",
        "timestamp": "2024-01-01T00:00:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {
                    "@id": "CVE-2024-TEST",
                    "name": "CVE-2024-TEST",
                },
                "timestamp": "2024-01-01T00:00:00Z",
                "products": [{"@id": "pkg:generic/vendor/product@1.0"}],
                "status": "not_affected",
                "action_statement": COMMENT,
                "action_statement_timestamp": "2024-01-01T00:00:00Z",
            }
        ],
    }
    filename = _write_raw_utf8(tmp_path, "openvex.json", doc)
    parser = OpenVEXParser()
    with _force_cp1252():
        header, product_info, vulnerabilities = parser.parse_openvex_json(filename)
    assert vulnerabilities[0]["comment"] == COMMENT


def test_spdx_raw_utf8_action_statement_roundtrips(tmp_path):
    """SPDX actionStatement with non-ASCII text must round-trip exactly."""
    doc = {
        "@graph": [
            {
                "type": "VexNotAffectedVulnAssessmentRelationship",
                "relationshipType": "doesNotAffect",
                "from": "urn:spdx.dev:vuln-CVE-2024-TEST",
                "assessedElement": "urn:product-vendor-product-1.0",
                "publishedTime": "2024-01-01T00:00:00Z",
                "actionStatement": COMMENT,
                "actionStatementTime": "2024-01-01T00:00:00Z",
                "to": ["urn:product-vendor-product-1.0"],
            }
        ]
    }
    filename = _write_raw_utf8(tmp_path, "spdx.json", doc)
    parser = SPDXVEXParser()
    with _force_cp1252():
        header, product_info, vulnerabilities = parser.parse_spdxvex_json(filename)
    assert vulnerabilities[0]["comment"] == COMMENT
