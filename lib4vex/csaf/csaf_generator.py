# Copyright (C) 2023 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

from csaf.generator import CSAFGenerator
from lib4sbom.data.vulnerability import Vulnerability

class CSAFVEXGenerator:

    # Order in which a status is chosen when findings for the same CVE disagree.
    # Any other status is reported as under_investigation by the CSAF generator.
    STATUS_PRIORITY = [
        "known_affected",
        "first_affected",
        "last_affected",
        "under_investigation",
        "recommended",
        "first_fixed",
        "fixed",
        "known_not_affected",
    ]

    def __init__(self, author ="Unknown author", creator = "Document Creator"):
        self.doc = {}
        self.author = author
        self.creator = creator
        self.csaf_gen = CSAFGenerator()

    def _group_by_id(self, vulnerabilities):
        groups = {}
        for vulnerability in vulnerabilities:
            groups.setdefault(vulnerability.get("id"), []).append(vulnerability)
        return groups.values()

    def _status_rank(self, finding):
        status = finding.get("status")
        if status not in self.STATUS_PRIORITY:
            status = "under_investigation"
        return self.STATUS_PRIORITY.index(status)

    def _merge_findings(self, findings):
        # CSAF allows a CVE to be listed only once. All statuses are reported
        # against the main product, so if the findings disagree the most severe
        # status applies, with the details of the findings which have it.
        rank = min(self._status_rank(finding) for finding in findings)
        findings = [f for f in findings if self._status_rank(f) == rank]
        merged = {}
        for finding in findings:
            for key, value in finding.items():
                if not merged.get(key):
                    merged[key] = value
        for key in ("comment", "action"):
            # Keep each distinct text once, in the original order
            texts = dict.fromkeys(f[key] for f in findings if f.get(key))
            if texts:
                merged[key] = "; ".join(texts)
        return merged

    def generate_csaf(self, vulnerabilities, metadata, product, new_revision=True):
        csaf_vuln = Vulnerability()
        self.csaf_gen.set_title("Technical Summary")
        if not metadata.get("title"):
            # CSAF requires a non-empty document title. Derive one from
            # the product when the caller did not supply a title.
            parts = [
                str(product.get(key))
                for key in ("name", "version")
                if product and product.get(key)
            ]
            title = " ".join(parts) + " VEX" if parts else "Technical Summary"
            self.csaf_gen.set_header_title(title)
        self.csaf_gen.set_value("author", self.author)
        # Product
        self.csaf_gen.add_product(product_name=product['name'], vendor=self.author, release=product['version'], sbom=product['sbom'])
        if len(metadata) > 0:
            # Extract attributes
            for attribute in metadata.keys():
                if attribute == "id":
                    self.csaf_gen.set_id(metadata["id"])
                elif attribute == "title":
                    self.csaf_gen.set_header_title(metadata["title"])
                else:
                    self.csaf_gen.set_value(attribute, metadata[attribute])
        if not metadata.get("title"):
            # CSAF requires a non-empty document title
            self.csaf_gen.set_header_title(f"{product['name']} {product['version']} VEX".strip())
        for findings in self._group_by_id(vulnerabilities):
            # Add products
            products = {(f.get("product"), f.get("release")): f for f in findings}
            for (product_name, release), finding in products.items():
                self.csaf_gen.add_product(
                    product_name=product_name,
                    vendor=finding.get("vendor"),
                    release=release,
                )
            vulnerability = self._merge_findings(findings)
            csaf_vuln.initialise()
            csaf_vuln.copy_vulnerability(vulnerability)
            # Avoid empty threat details: keep a supplied comment or use the status.
            self.csaf_gen.add_vulnerability(
                product_name=csaf_vuln.get_value("product"),
                release=csaf_vuln.get_value("release"),
                id=csaf_vuln.get_value("id"),
                description=csaf_vuln.get_value("description") or None,
                status=csaf_vuln.get_value("status"),
                comment=csaf_vuln.get_value("comment") or csaf_vuln.get_value("status"),
                justification=csaf_vuln.get_value("justification"),
                created=csaf_vuln.get_value("created"),
                remediation=csaf_vuln.get_value("remediation"),
                action=csaf_vuln.get_value("action")
            )
        self.csaf_gen.generate_csaf()
        if not new_revision and metadata.get("revision"):
            self._keep_revision(metadata)

    def _keep_revision(self, metadata):
        """Replace the revision added by the CSAF generator with a record of the update."""
        tracking = self.csaf_gen.csaf_document["document"]["tracking"]
        *previous, latest = metadata["revision"]
        # CSAF does not allow two history items with the same number, so
        # record the update in the summary of the latest one.
        update = f"Updated {tracking['current_release_date']}"
        if metadata.get("revision_reason"):
            update = f"{update}: {metadata['revision_reason']}"
        latest = {**latest, "summary": f"{latest['summary']}; {update}"}
        tracking["revision_history"] = [*previous, latest]
        tracking["version"] = latest["number"]

    def get_document(self):
        return self.csaf_gen.csaf_document

    def get_revision(self):
        return self.csaf_gen.get_revision()