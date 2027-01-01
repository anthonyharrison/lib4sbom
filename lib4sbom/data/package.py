# Copyright (C) 2025 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import re
import string

from lib4sbom.license import LicenseScanner


class SBOMPackage:
    def __init__(self):
        self.package = {}
        self.license = LicenseScanner()

    def _text(self, text_item):
        # Reomve non-ascii characters
        return (
            "".join([i if ord(i) < 128 else "" for i in text_item])
            .replace("<text>", "")
            .replace("</text>", "")
            .strip()
        )
        # return text_item.replace("<text>", "").replace("</text>", "")

    def _url_valid(self, url):
        url_pattern = (
            "(?:(?:(?:git|svn)\\+)?(?:http|https|ssh|git|svn|sftp|ftp)://)?"
            "[a-z0-9]+([\\-\\.]{1}[a-z0-9]+){0,100}\\.[a-z]{2,}(:[0-9]{1,5})?(\\/.*)?"
        )
        # Simple check to catch multiple URLs
        if " " in url:
            return False
        return re.fullmatch(url_pattern, url, re.IGNORECASE) is not None

    def initialise(self):
        self.package = {}

    def set_name(self, name):
        self.package["name"] = name

    def set_id(self, id):
        self.package["id"] = id

    def set_type(self, type):
        # Handle all types as upper case. Handle mismatch of _ and - in SPDX
        package_type = type.upper().replace("_", "-").strip()
        # Subset of SPDX and CycloneDX types/purpose
        if package_type in [
            "APPLICATION",
            "FRAMEWORK",
            "LIBRARY",
            "CONTAINER",
            "OPERATING-SYSTEM",
            "DEVICE",
            "FIRMWARE",
            "FILE",
            "MACHINE-LEARNING-MODEL",
            "DATA",
            "DEVICE-DRIVER",
            "PLATFORM",
            "CRYPTOGRAPHIC-ASSET",
        ]:
            self.package["type"] = package_type
        else:
            # SPDX purpose of OTHER, INSTALL, ARCHIVE, SOURCE not supported by CycloneDX
            self.package["type"] = "FILE"

    def set_version(self, version):
        # self.package["version"] = self._semantic_version(version)
        self.package["version"] = str(version)
        my_id = self.package.get("id")
        my_name = self.get_name()
        if my_id is None and my_name is not None:
            self.set_id(self.get_name() + "_" + str(self.package["version"]))

    def _validate_supplier_type(self, type):
        supplier_type = type.lower().strip()
        if supplier_type in [
            "person",
            "organization",
        ]:
            return supplier_type.capitalize()
        if supplier_type == "author":
            return "Person"
        if supplier_type == "unknown":
            return "UNKNOWN"
        return "Organization"

    def set_supplier(self, type, name):
        if len(name) > 0:
            self.package["supplier_type"] = self._validate_supplier_type(type.strip())
            self.package["supplier"] = name

    def set_originator(self, type, name):
        if len(name) > 0:
            self.package["originator_type"] = self._validate_supplier_type(type.strip())
            self.package["originator"] = name

    def set_downloadlocation(self, location):
        if self._url_valid(location):
            self.package["downloadlocation"] = location

    def set_filename(self, filename):
        self.package["filename"] = filename

    def set_homepage(self, page):
        if self._url_valid(page):
            self.package["homepage"] = page

    def set_sourceinfo(self, info):
        if len(info) > 0:
            self.package["sourceinfo"] = self._text(info)

    def set_filesanalysis(self, analysis):
        self.package["filesanalysis"] = analysis

    def set_checksum(self, type, value):
        # Only store valid checksums
        if self._valid_checksum(value) and self._valid_algorithm(type.strip()):
            # Allow multiple entries
            checksum_entry = [type.strip(), value.lower()]
            if "checksum" in self.package:
                self.package["checksum"].append(checksum_entry)
            else:
                self.package["checksum"] = [checksum_entry]

    def set_property(self, name, value):
        # Allow multiple entries
        if value is not None:
            property_entry = [name.strip(), value]
            if "property" in self.package:
                self.package["property"].append(property_entry)
            else:
                self.package["property"] = [property_entry]

    def set_tag(self, name):
        # Allow multiple entries
        if name is not None:
            tag_entry = name.strip()
            if "tag" in self.package:
                self.package["tag"].append(tag_entry)
            else:
                self.package["tag"] = [tag_entry]

    def set_licenseconcluded(self, license, name=None):
        self.package["licenseconcluded"] = license
        if name is not None:
            # Use name if not SPDX license. license is then assumed to be the license text
            self.package["licensename"] = name

    def set_licensedeclared(self, license, name=None):
        self.package["licensedeclared"] = license
        if name is not None:
            # Use name if not SPDX license. license is then assumed to be the license text
            self.package["licensename"] = name

    def set_license_expression(self, expression, acknowledgement=None):
        if acknowledgement == "concluded":
            self.package["licenseconcluded"] = expression
            self.package.pop("licensedeclared", None)
        elif acknowledgement == "declared":
            self.package["licensedeclared"] = expression
            self.package.pop("licenseconcluded", None)
        else:
            self.package["licenseconcluded"] = expression
            self.package["licensedeclared"] = expression
        self.package.pop("licensename", None)
        self.package.pop("licensetext", None)
        self.package.pop("licenselist", None)

    def set_licenselist(self, list):
        self.package["licenselist"] = list

    def set_licensecomments(self, comment):
        if len(comment) > 0:
            self.package["licensecomments"] = self._text(comment)

    def set_licenseinfoinfiles(self, license_info):
        # Validate license
        license_id = self.license.find_license(license_info)
        # Only include if valid license
        if license_id != "UNKNOWN":
            if "licenseinfoinfiles" in self.package:
                self.package["licenseinfoinfiles"].append(license_info)
            else:
                self.package["licenseinfoinfiles"] = [license_info]

    def set_attribution(self, value):
        # Allow multiple entries
        attribution_entry = [value]
        if "attribution" in self.package:
            self.package["attribution"].append(attribution_entry)
        else:
            self.package["attribution"] = [attribution_entry]

    def set_externalreference(self, category, ref_type, locator):
        # Valid categories (CycloneDX)
        valid_categories = [
            "vcs",
            "issue-tracker",
            "website",
            "advisories",
            "bom",
            "mailing-list",
            "social",
            "chat",
            "documentation",
            "support",
            "source-distribution",
            "distribution",
            "distribution-intake",
            "license",
            "build-meta",
            "build-system",
            "release-notes",
            "security-contact",
            "model-card",
            "log",
            "configuration",
            "evidence",
            "formulation",
            "attestation",
            "threat-model",
            "adversary-model",
            "risk-assessment",
            "vulnerability-assertion",
            "exploitability-statement",
            "pentest-report",
            "static-analysis-report",
            "dynamic-analysis-report",
            "runtime-analysis-report",
            "component-analysis-report",
            "maturity-report",
            "certification-report",
            "codified-infrastructure",
            "quality-metrics",
            "poam",
            "electronic-signature",
            "digital-signature",
            "rfc-9116",
            "other",
        ]
        # Reference type may be RDF URI e.g. http://spdx.org/rdf/references/cpe23Type
        ref_type = ref_type.strip().rsplit("/")[-1]
        if len(locator) > 0:
            # Allow multiple entries
            if category in [
                "SECURITY",
                "PACKAGE-MANAGER",
                "PACKAGE_MANAGER",
            ] and ref_type in ["cpe22Type", "cpe23Type", "purl"]:
                reference_entry = [category, ref_type.strip(), locator]
            else:
                # Validate type CycloneDX has many more reference types
                if ref_type.lower() not in valid_categories:
                    ref_type = "other"
                reference_entry = [category, ref_type.lower().strip(), locator]
            if "externalreference" in self.package:
                self.package["externalreference"].append(reference_entry)
            else:
                self.package["externalreference"] = [reference_entry]

    def _escape(self, str):
        escaped = ""
        escape_char = False
        for i in range(0, len(str)):
            char = str[i]
            if escape_char or char.isalnum() or char in [".", "_", "-"]:
                escaped = f"{escaped}{char}"
                escape_char = False
            elif char == "\\":
                escaped = f"{escaped}{char}"
                escape_char = True
            elif char == "$":
                escaped = f"{escaped}\\:"
            else:
                escaped = f"{escaped}\\{char}"
        return escaped

    def set_cpe(self, vector, cpetype="cpe23Type"):
        # CPE type may be RDF URI e.g. http://spdx.org/rdf/references/cpe23Type
        cpetype = cpetype.strip().rsplit("/")[-1]
        if cpetype in ["cpe22Type", "cpe23Type"]:
            # Validate vector
            elements = vector.replace("\\:", "$").split(":")
            if cpetype == "cpe23Type":
                part = elements[2].lower()
                supplier = self._escape(elements[3].replace(" ", "_").lower())
                package = self._escape(elements[4])
                version = self._escape(elements[5])
                # CPE 2.3 has seven attributes after version. Preserve the
                # input values, including wildcards, and pad omitted trailing
                # attributes with wildcards. Escaped colons were protected with
                # '$' while splitting and need to be restored.
                trailing = (elements[6:] + ["*"] * 7)[:7]
                trailing = [element.replace("$", "\\:") for element in trailing]
                new_vector = ":".join(
                    ["cpe", "2.3", part, supplier, package, version, *trailing]
                )
            else:
                supplier = self._escape(elements[2].replace(" ", "_").lower())
                package = self._escape(elements[3])
                version = self._escape(elements[4])
                new_vector = f"cpe:{elements[1]}:{supplier}:{package}:{version}"
            self.set_externalreference("SECURITY", cpetype, new_vector)

    def set_purl(self, purl_value):
        if isinstance(purl_value,str) and len(purl_value) > 0:
            self.set_externalreference("PACKAGE_MANAGER", "purl", purl_value)

    def set_copyrighttext(self, text):
        if len(text) > 0:
            self.package["copyrighttext"] = self._text(text)

    def set_comment(self, comment):
        if len(comment) > 0:
            self.package["comment"] = self._text(comment)

    def set_summary(self, summary):
        if len(summary) > 0:
            self.package["summary"] = self._text(summary)

    def set_description(self, description):
        if len(description) > 0:
            self.package["description"] = self._text(description)

    def set_evidence(self, evidence):
        if "evidence" in self.package:
            self.package["evidence"].append(evidence)
        else:
            self.package["evidence"] = [evidence]

    def set_value(self, key, value):
        self.package[key] = value

    def get_package(self):
        return self.package

    def get_value(self, attribute):
        return self.package.get(attribute, None)

    def get_purl(self):
        # Return Package URL if present
        if "externalreference" in self.package:
            for e in self.package["externalreference"]:
                category, element, value = e
                if element == "purl" and len(value) > 0:
                    return value
        return None

    def get_cpe(self):
        # Return CPE record if present
        if "externalreference" in self.package:
            for e in self.package["externalreference"]:
                category, element, value = e
                # CPE type may be RDF URI e.g. http://spdx.org/rdf/references/cpe23Type
                element = element.strip().rsplit("/")[-1]
                if element in ["cpe22Type", "cpe23Type"]:
                    return value
        return None

    def debug_package(self):
        print("OUTPUT:", self.package)

    def show_package(self):
        for key in self.package:
            print(f"{key}    : {self.package[key]}")

    def copy_package(self, package_info):
        for key in package_info:
            self.set_value(key, package_info[key])

    def get_name(self):
        return self.get_value("name")

    def _semantic_version(self, version):
        return version.split("-")[0] if "-" in version else version

    def _valid_checksum(self, value):
        # Checksum length is either 32, 40, 64, 96 or 128 characters
        if len(value) not in [32, 40, 64, 96, 128]:
            return False
        # Only allow valid hex or decimal digits
        return all(c in string.hexdigits for c in value.lower())

    def _valid_algorithm(self, algorithm):
        algorithms = [
            "MD5",
            "SHA1",
            "SHA256",
            "SHA384",
            "SHA512",
            "SHA3-256",
            "SHA3-384",
            "SHA3-512",
            "BLAKE2b-256",
            "BLAKE2b-384",
            "BLAKE2b-512",
            "BLAKE3",
        ]
        return algorithm in algorithms
