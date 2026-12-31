# Copyright (C) 2023 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import os
import json
from packageurl import PackageURL

from lib4sbom.data.vulnerability import Vulnerability

class OpenVEXParser:
    def __init__(self):
        self.debug = os.getenv("LIB4VEX_DEBUG") is not None

    def parse(self, vex_file):
        """parses OpenVEX file extracting vulnerability information"""
        if vex_file.endswith("json"):
            return self.parse_openvex_json(vex_file)
        else:
            return None

    def parse_openvex_json(self, filename):
        data = json.load(open(filename, encoding="utf-8"))
        product_info = {}
        # Extract header info
        header={}
        vulnerabilities = []
        if data.get("@id") is None:
            # Doesn't look like a OPENVEX document
            return header, product_info, vulnerabilities

        header["id"]=data["@id"]
        header["author"]=data["author"]
        header["role"]=data.get("role")
        header["timestamp"]=data["timestamp"]
        header["version"]=data["version"]
        # Extract vulnerability info
        vuln_info = Vulnerability(validation="openvex")
        for vulnerability in data["statements"]:
            # A statement without a timestamp inherits the document timestamp
            timestamp = vulnerability.get("timestamp", data["timestamp"])
            # A statement applies to one or more products
            for p in vulnerability["products"]:
                purl, name, release = self._product(p)
                vuln_info.initialise()
                vuln_info.set_id(vulnerability["vulnerability"]["name"])
                if purl is not None:
                    vuln_info.set_value("purl", purl)
                vuln_info.set_name(name)
                vuln_info.set_release(release)
                vuln_info.set_status(vulnerability["status"])
                vuln_info.set_value("created", timestamp)
                if vulnerability.get("justification") is not None:
                    vuln_info.set_value(
                        "justification", vulnerability.get("justification")
                    )
                if vulnerability.get("action_statement") is not None:
                    vuln_info.set_value("comment", vulnerability.get("action_statement"))
                    if vulnerability.get("action_statement_timestamp") is not None:
                        vuln_info.set_value(
                            "action_timestamp",
                            vulnerability.get("action_statement_timestamp"),
                        )
                product_info[name] = {"name": name, "version": release}
                vulnerabilities.append(vuln_info.get_vulnerability())
        return header, product_info, vulnerabilities

    def _product(self, product):
        """Returns the PURL, name and version of an OpenVEX product.

        The product @id is an IRI which is not necessarily a PURL, and a product
        can be identified through its identifiers instead of an @id.
        """
        identifiers = product.get("identifiers", {})
        product_id = product.get("@id")
        for candidate in (product_id, identifiers.get("purl")):
            if candidate is None:
                continue
            try:
                purl = PackageURL.from_string(candidate).to_dict()
            except ValueError:
                continue
            return candidate, purl["name"], purl["version"]
        if product_id is None:
            product_id = identifiers.get("cpe23", identifiers.get("cpe22"))
        return None, product_id, None
