# Copyright (C) 2023 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

from datetime import datetime, timezone

from lib4sbom.generator import SBOMGenerator
from lib4sbom.sbom import SBOM
from lib4sbom.data.vulnerability import Vulnerability
from lib4sbom.data.package import SBOMPackage
from lib4sbom.data.document import SBOMDocument
from lib4vex.version import VERSION

class CycloneDXVEXGenerator:
    """
    Generate CycloneDX document.
    """

    def __init__(self, author ="Unknown author", creator = "Document Creator"):
        self.doc = {}
        self.author = author
        self.creator = creator
        self.sbom = SBOM()
        self.document = SBOMDocument()
        self.sbom_document = SBOMGenerator(format='json', sbom_type='cyclonedx', application="lib4vex", version=VERSION)
        self.revision = 1

    def generate_cyclonedx(self, vulnerabilities, product, metadata, new_revision=True):
        self.revision = metadata.get("bom_version", "0")
        version = int(self.revision)+1 if new_revision else max(int(self.revision), 1)
        self.sbom.set_bom_version(version)
        if metadata.get("property") is not None:
            for p in metadata.get("property"):
                self.sbom.set_property(p['name'], p['value'])
        if new_revision:
            self.sbom.set_property(f"Revision_{version}",metadata.get("revision_reason","Initial version"))
        else:
            # Record when the document was updated against the existing revision
            update = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if metadata.get("revision_reason"):
                update = f"{update}: {metadata['revision_reason']}"
            self.sbom.set_property(f"Revision_{version}_updated", update)
        #self.document.set_metadata_supplier(metadata.get("author_url"))
        name = f'{metadata.get("supplier","")}#{metadata.get("supplier_url","")}'
        if name != "#":
            self.document.set_creator("person",name)
        self.document.set_metadata_version(product["version"])
        self.document.set_metadata_supplier(self.author)
        # Emit a component for every affected product referenced by a
        # vulnerability, otherwise affects[].ref values point to
        # undefined BOM references.
        packages = {}
        for vulnerability in vulnerabilities:
            for affected in vulnerability.get("affects") or []:
                ref = affected.get("ref") if isinstance(affected, dict) else None
                # BOM-Links refer to another document, not a local component.
                if isinstance(ref, str) and ref.startswith("urn:cdx:"):
                    continue
                if ref and ref not in packages:
                    package = SBOMPackage()
                    package.initialise()
                    if vulnerability.get("product"):
                        package.set_name(str(vulnerability["product"]))
                    if vulnerability.get("release"):
                        package.set_version(str(vulnerability["release"]))
                    package.set_value("bom-ref", ref)
                    packages[ref] = package.get_package()
        if packages:
            self.sbom.add_packages(packages)
        self.sbom.add_vulnerabilities(vulnerabilities)
        self.sbom.add_document(self.document.get_document())
        self.sbom_document.generate(project_name=product["name"], sbom_data = self.sbom.get_sbom(), send_to_output=False)

    def get_document(self):
        return self.sbom_document.get_sbom()

    def get_revision(self):
        return self.revision



