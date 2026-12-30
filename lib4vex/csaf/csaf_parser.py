# Copyright (C) 2023 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import os

from csaf.parser import CSAFParser
from packageurl import PackageURL


class CSAFVEXParser:
    def __init__(self):
        self.debug = os.getenv("LIB4VEX_DEBUG") is not None
        self.csaf_parse = CSAFParser()

    def parse(self, vex_file):
        """parses CSAF file extracting vulnerability information"""
        if vex_file.endswith("json"):
            return self.parse_csaf_json(vex_file)
        else:
            return None

    def parse_csaf_json(self, filename):
        self.csaf_parse.parse_file(filename)
        metadata = self.csaf_parse.get_metadata()
        product = self.csaf_parse.get_product()
        vulnerabilities = self.csaf_parse.get_vulnerabilities()
        raw_data = getattr(self.csaf_parse, "data", None)
        if not isinstance(raw_data, dict):
            return metadata, product, vulnerabilities

        product_purls = self._extract_product_purls(raw_data.get("product_tree", {}))
        for product_id, purl in product_purls.items():
            if isinstance(product, dict) and product_id in product:
                product[product_id].setdefault("purl", purl)

        normalized_vulns = self._normalize_vulnerabilities(
            vulnerabilities,
            raw_data.get("vulnerabilities", []),
            product,
            product_purls,
        )
        return metadata, product, normalized_vulns

    def _extract_product_purls(self, product_tree):
        """Collect explicit PURLs from product_tree product_identification_helper entries."""
        purls = {}
        if not isinstance(product_tree, dict):
            return purls

        def walk_branches(branches):
            if not isinstance(branches, list):
                return
            for branch in branches:
                if not isinstance(branch, dict):
                    continue
                prod = branch.get("product")
                if isinstance(prod, dict):
                    pid = prod.get("product_id")
                    helper = prod.get("product_identification_helper")
                    if pid and isinstance(helper, dict) and helper.get("purl"):
                        purls[pid] = helper["purl"]
                walk_branches(branch.get("branches"))

        walk_branches(product_tree.get("branches"))
        for prod in product_tree.get("full_product_names", []) or []:
            if not isinstance(prod, dict):
                continue
            pid = prod.get("product_id")
            helper = prod.get("product_identification_helper")
            if pid and isinstance(helper, dict) and helper.get("purl"):
                purls[pid] = helper["purl"]
        return purls

    @staticmethod
    def _build_purl(product_entry, explicit_purl=None):
        """Return an explicit PURL or build a generic PURL from product metadata."""
        if explicit_purl:
            return explicit_purl
        if not isinstance(product_entry, dict):
            return None
        name = product_entry.get("product")
        if not name or name == "Not defined":
            return None
        vendor = product_entry.get("vendor") or None
        version = product_entry.get("version") or None
        try:
            return PackageURL(
                type="generic",
                namespace=vendor,
                name=name,
                version=version,
            ).to_string()
        except ValueError:
            return None

    @staticmethod
    def _matches_product(item, product_id):
        """Return True if a CSAF sub-entry applies to product_id (or has no product_ids)."""
        product_ids = item.get("product_ids")
        if not product_ids:
            return True
        return product_id in product_ids

    @staticmethod
    def _collect_status_products(raw_vuln, base_vuln):
        """Extract (status, product_id) pairs for a CSAF vulnerability."""
        pairs = []
        seen = set()

        product_status = raw_vuln.get("product_status")
        if isinstance(product_status, dict):
            for status, product_ids in product_status.items():
                if not isinstance(product_ids, list):
                    continue
                for pid in product_ids:
                    if pid and (status, pid) not in seen:
                        seen.add((status, pid))
                        pairs.append((status, pid))

        if pairs:
            return pairs

        fallback_status = base_vuln.get("status")
        fallback_pids = []
        for section in ("flags", "threats", "remediations"):
            for entry in raw_vuln.get(section) or []:
                if isinstance(entry, dict):
                    for pid in entry.get("product_ids") or []:
                        if pid and pid not in fallback_pids:
                            fallback_pids.append(pid)

        existing_pid = base_vuln.get("Product")
        if isinstance(existing_pid, list):
            for pid in existing_pid:
                if pid and pid not in fallback_pids:
                    fallback_pids.append(pid)
        elif existing_pid and existing_pid not in fallback_pids:
            fallback_pids.append(existing_pid)

        return [(fallback_status, pid) for pid in fallback_pids]

    def _normalize_vulnerabilities(
        self, vulnerabilities, raw_vulns, product, product_purls
    ):
        """Normalize CSAF vulnerabilities with product metadata and impact/action."""
        normalized = []
        product_map = product if isinstance(product, dict) else {}

        for idx, base_vuln in enumerate(vulnerabilities):
            raw_vuln = (
                raw_vulns[idx]
                if idx < len(raw_vulns) and isinstance(raw_vulns[idx], dict)
                else {}
            )
            status_products = self._collect_status_products(raw_vuln, base_vuln)
            if not status_products:
                normalized.append(dict(base_vuln))
                continue

            for status, pid in status_products:
                entry = dict(base_vuln)
                if status:
                    entry["status"] = status
                entry["Product"] = pid

                prod_info = product_map.get(pid)
                if isinstance(prod_info, dict):
                    name = prod_info.get("product")
                    version = prod_info.get("version")
                    vendor = prod_info.get("vendor")
                    if name and name != "Not defined":
                        entry["product"] = name
                    if version:
                        entry["release"] = version
                    if vendor:
                        entry["vendor"] = vendor

                purl = self._build_purl(prod_info, product_purls.get(pid))
                if purl:
                    entry["purl"] = purl

                # Scope flags, impact threats, and remediation actions per product ID
                # while keeping impact and action distinct.
                self._apply_scoped_fields(entry, raw_vuln, pid)
                normalized.append(entry)

        return normalized

    def _apply_scoped_fields(self, entry, raw_vuln, product_id):
        """Populate per-product justification, impact, remediation, and action fields."""
        flags = raw_vuln.get("flags")
        if isinstance(flags, list) and flags:
            matched_flag = None
            for flag in flags:
                if isinstance(flag, dict) and self._matches_product(flag, product_id):
                    matched_flag = flag
            if matched_flag is not None:
                if matched_flag.get("label"):
                    entry["justification"] = matched_flag["label"]
                if matched_flag.get("date"):
                    entry["created"] = matched_flag["date"]
            else:
                entry.pop("justification", None)

        threats = raw_vuln.get("threats")
        if isinstance(threats, list) and threats:
            matched_impact = None
            for threat in threats:
                if (
                    isinstance(threat, dict)
                    and threat.get("category") == "impact"
                    and self._matches_product(threat, product_id)
                ):
                    matched_impact = threat.get("details")
            if matched_impact is not None:
                entry["impact"] = matched_impact
            else:
                entry.pop("impact", None)

        remediations = raw_vuln.get("remediations")
        if isinstance(remediations, list) and remediations:
            matched_remediation = None
            for remediation in remediations:
                if isinstance(remediation, dict) and self._matches_product(
                    remediation, product_id
                ):
                    matched_remediation = remediation
            if matched_remediation is not None:
                if matched_remediation.get("category"):
                    entry["remediation"] = matched_remediation["category"]
                if matched_remediation.get("details"):
                    entry["action"] = matched_remediation["details"]
            else:
                entry.pop("remediation", None)
                entry.pop("action", None)
