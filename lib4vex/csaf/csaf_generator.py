# Copyright (C) 2023 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

from csaf.generator import CSAFGenerator
from lib4sbom.data.vulnerability import Vulnerability

class CSAFVEXGenerator:

    def __init__(self, author ="Unknown author", creator = "Document Creator"):
        self.doc = {}
        self.author = author
        self.creator = creator
        self.csaf_gen = CSAFGenerator()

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
        seen_vulnerabilities = set()
        for vulnerability in vulnerabilities:
            csaf_vuln.initialise()
            csaf_vuln.copy_vulnerability(vulnerability)
            product_name = csaf_vuln.get_value("product")
            release = csaf_vuln.get_value("release")
            # Skip exact duplicates: CSAF does not allow the same
            # CVE/product/status relationship to be repeated.
            vuln_key = (
                csaf_vuln.get_value("id"),
                product_name,
                release,
                csaf_vuln.get_value("status"),
            )
            if vuln_key in seen_vulnerabilities:
                continue
            seen_vulnerabilities.add(vuln_key)
            # Add product
            self.csaf_gen.add_product(
                product_name=product_name,
                vendor=csaf_vuln.get_value("vendor"),
                release=release,
            )
            # Avoid empty threat details: keep a supplied comment or use the status.
            self.csaf_gen.add_vulnerability(
                product_name=product_name,
                release=release,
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