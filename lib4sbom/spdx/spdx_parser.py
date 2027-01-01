# Copyright (C) 2024 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import json
import re
from datetime import datetime

import defusedxml.ElementTree as ET
import yaml

from lib4sbom.data.document import SBOMDocument
from lib4sbom.data.file import SBOMFile
from lib4sbom.data.identifier import SBOMIdentifier
from lib4sbom.data.license import SBOMLicense
from lib4sbom.data.package import SBOMPackage
from lib4sbom.data.relationship import SBOMRelationship
from lib4sbom.exception import SBOMParserException
from lib4sbom.license import LicenseScanner
from lib4sbom.sbom import ParserType
from lib4sbom.data.vulnerability import Vulnerability


class SPDXParser:
    def __init__(self):
        # Vulnerabilities only in SPDX3
        self.vulnerabilities = []
        # Services not in SPDX
        self.services = []
        self.user_licences = []
        self.license_scanner = LicenseScanner()
        self.debug = False
        self.parsed = {
            "document": {},
            "files": {},
            "packages": {},
            "relationships": [],
            "vulnerabilities": [],
            "services": [],
            "licences": [],
            "definitions": [],
            "signature": {},
        }

    def parse(self, sbom_string: str, parser_type: ParserType = None):
        """parses SPDX SBOM string"""

        # SPDX
        # Check for SPDX JSON
        if (
            parser_type == ParserType.SPDX_JSON
            or parser_type == ParserType.SPDX_JSONLD
            or parser_type == ParserType.JSON
            or sbom_string.startswith("{")
        ):
            try:
                sbom_dict = json.loads(sbom_string)
                # Might be a protobom file
                if sbom_dict.get("sbom") is not None:
                    sbom_dict = sbom_dict["sbom"]
                # Might be an Into attestation
                if sbom_dict.get("predicateType"):
                    if "spdx.dev/Document" in sbom_dict.get("predicateType"):
                        sbom_dict = sbom_dict.get("predicate")
                if sbom_dict.get("@graph") is not None:
                    # we have SPDX3
                    return self._parse_spdx3_data(sbom_dict["@graph"])
                if sbom_dict["spdxVersion"]:
                    return self._parse_spdx_data(sbom_dict)
            except json.JSONDecodeError:
                # Unable to process file. Probably not a JSON file
                raise SBOMParserException("SPDX: JSON file unable to be processed")
            except KeyError:
                pass

        # Check for SPDX RDF
        if parser_type == ParserType.SPDX_RDF or (
            sbom_string.startswith("<") and "<spdx:packages>" in sbom_string
        ):
            lines = sbom_string.splitlines()
            return self.parse_spdx_rdf(lines)

        # Check for SPDX XML
        if parser_type == ParserType.SPDX_XML or sbom_string.startswith("<"):
            try:
                root = ET.fromstring(sbom_string)
                schema = root.tag[: root.tag.find("}") + 1]
                packages = root.findall(schema + "packages")
                if packages:
                    return self.parse_spdx_xml(schema, packages)
            except ET.ParseError:
                pass

        # Check for SPDX YAML
        # Loading YAML is slow, so skip content which cannot be an SPDX document
        if parser_type == ParserType.SPDX_YML or (
            parser_type is None and "SPDXID" in sbom_string
        ):
            try:
                yml_data = yaml.safe_load(sbom_string)
                if "SPDXID" in yml_data:
                    return self._parse_spdx_data(yml_data)
            except yaml.YAMLError:
                pass

        # Check for SPDX tag-value
        if parser_type == ParserType.SPDX_TAG or "PackageName:" in sbom_string:
            lines = sbom_string.splitlines()
            return self.parse_spdx_tag(lines)

        # return (
        #     {},
        #     {},
        #     {},
        #     [],
        #     self.vulnerabilities,
        #     self.services,
        #     self.user_licences,
        # )
        return self.parsed

    def get_lifecycle(self, comment):
        # Use to extract lifecycle from comment. Assumes follows OpenChain telco format
        # SBOM Type: Design|Source|Build|Analyzed|Deployed|Runtime <extra>
        sbomtype_to_lifecycle = {
            "Design": "design",
            "Source": "pre-build",
            "Build": "build",
            "Analyzed": "post-build",
            "Deployed": "operations",
            "Runtime": "discovery",
        }
        sbomtype = re.match(r"SBOM Type: (\w+)", comment)
        if sbomtype is None:
            return None
        # The comment is free text so the type may not be a known one
        return sbomtype_to_lifecycle.get(sbomtype.group(1).capitalize())

    def _validate_license(self, license_id):
        # correct licence ids
        return self.license_scanner.find_license_id(license_id)

    def _normalise_ref_type(self, ref_type):
        return ref_type.strip().rsplit("/")[-1]

    def parse_spdx_tag(self, lines: list[str]):
        """parses SPDX tag value file extracting all SBOM data"""
        DEFAULT_VERSION = ""
        spdx_document = SBOMDocument()
        packages = {}
        spdx_package = SBOMPackage()
        spdx_package.initialise()
        package = None
        # Maintain mapping of document/file/package ids to names
        elements = {}
        element_name = "UNDEFINED"
        versions = {}
        version = DEFAULT_VERSION
        files = {}
        spdx_file = SBOMFile()
        spdx_file.initialise()
        file = None
        file_element = False
        document_element = False
        spdx_id = "NOT_DEFINED"
        relationships = []
        spdx_relationship = SBOMRelationship()
        spdx_relationship.initialise()
        spdx_licenses = SBOMLicense()
        spdx_licenses.initialise()

        i = 0
        while i < len(lines):
            line = lines[i].strip()
            extracted_data = ""
            # Check for the opening tag of text entry which can be multi-line
            if "<text>" in line and "</text>" in line:
                start = line.find("<text>") + len("<text>")
                end = line.find("</text>")
                extracted_data = line[start:end]
            elif "<text>" in line:
                current_block = []
                # Capture any text appearing after <text> on the same line
                _, remainder = line.split("<text>", 1)
                if remainder.strip():
                    current_block.append(remainder)
                i += 1

                # Consume lines until the closing tag is found
                while i < len(lines):
                    current_line = lines[i]
                    if "</text>" in current_line:
                        content_before, _ = current_line.split("</text>", 1)
                        if content_before.strip():
                            current_block.append(content_before)
                        break
                    else:
                        current_block.append(current_line)
                    i += 1
                # Assemble the complete text block
                extracted_data = "\n".join(current_block)

            line_elements = line.split(":")
            if line_elements[0] == "SPDXVersion":
                spdx_version = line_elements[1].strip().rstrip("\n")
                spdx_document.set_version(spdx_version)
                spdx_document.set_type("spdx")
                document_element = True
            elif line_elements[0] == "DataLicense":
                license_version = line_elements[1].strip().rstrip("\n")
                spdx_document.set_datalicense(license_version)
            elif line_elements[0] == "LicenseListVersion":
                license_version = line_elements[1].strip().rstrip("\n")
                spdx_document.set_licenselist(license_version)
            elif line_elements[0] == "DocumentName":
                spdx_document_name = line_elements[1].strip().rstrip("\n")
                spdx_document.set_name(spdx_document_name)
                element_name = spdx_document_name
                if not document_element:
                    # ID can come before name
                    elements[spdx_id] = element_name
            elif line_elements[0] == "DocumentNamespace":
                # Capture all data after tag
                namespace = line[len("DocumentNamespace:") :].strip().rstrip("\n")
                line.find(namespace)
                spdx_document.set_value("uuid", namespace)
            elif line_elements[0] == "Created":
                # Capture all data after tag
                created = line[len("Created:") :].strip().rstrip("\n")
                line.find(created)
                spdx_document.set_created(created)
            elif line_elements[0] == "Creator":
                creator_type = line_elements[1].strip()
                # Capture all data after creator type
                creator = (
                    line[line.find(creator_type) + len(creator_type) + 1 :]
                    .strip()
                    .rstrip("\n")
                )
                if creator_type == "Organization":
                    spdx_document.set_value("metadata_supplier", creator)
                else:
                    spdx_document.set_creator(creator_type, creator)
            elif line_elements[0] == "CreatorComment":
                comment = extracted_data
                lifecycle = self.get_lifecycle(comment)
                if lifecycle is not None:
                    spdx_document.set_value("lifecycle", lifecycle)
            if line_elements[0] == "FileName":
                # Is this a new file?
                if file is not None and file not in files:
                    # Save file metadata
                    files[file] = spdx_file.get_file()
                file = line_elements[1].strip().rstrip("\n")
                # Reset all variables
                spdx_file.initialise()
                spdx_file.set_name(file)
                file_element = True
                element_name = file
            elif line_elements[0] == "FileType":
                filetype = line_elements[1].strip().rstrip("\n")
                spdx_file.set_filetype(filetype)
            elif line_elements[0] == "SPDXID":
                spdx_id = line_elements[1].strip().rstrip("\n")
                # Applies to either a document, file or package
                if document_element:
                    spdx_document.set_id(spdx_id)
                    document_element = False
                elif file_element:
                    spdx_file.set_id(spdx_id)
                else:
                    spdx_package.set_id(spdx_id)
                # Assume ID is after name
                elements[spdx_id] = element_name
            elif line_elements[0] == "FileChecksum":
                checksum_type = line_elements[1]
                checksum = line_elements[2].strip().rstrip("\n")
                spdx_file.set_checksum(checksum_type, checksum)
            elif line_elements[0] == "LicenseConcluded":
                license_concluded = line_elements[1].strip().rstrip("\n")
                spdx_file.set_licenseconcluded(
                    self._validate_license(license_concluded)
                )
            elif line_elements[0] == "LicenseInfoInFile":
                license_info = line_elements[1].strip().rstrip("\n")
                spdx_file.set_licenseinfoinfile(license_info)
            elif line_elements[0] == "LicenseComments":
                license_info = extracted_data
                spdx_file.set_licensecomment(license_info)
            elif line_elements[0] == "FileCopyrightText":
                copyright_text = extracted_data
                spdx_file.set_copyrighttext(copyright_text)
            elif line_elements[0] == "FileComment":
                comment_text = extracted_data
                spdx_file.set_comment(comment_text)
            elif line_elements[0] == "FileNotice":
                note = extracted_data
                spdx_file.set_notice(note)
            elif line_elements[0] == "FileAttributionText":
                attribution = extracted_data
                spdx_file.set_attribution(attribution)

            if line_elements[0] == "PackageName":
                # Is this a new package?
                if package is not None:
                    # Save package metadata
                    package_tuple = (package, version, spdx_id)
                    if package_tuple in packages:
                        if self.debug:
                            print(f"Duplicate package detected {package} {version}")
                    else:
                        packages[package_tuple] = spdx_package.get_package()
                    version = DEFAULT_VERSION
                # Need to handle packages that may include : in name
                package = line.split("PackageName:", 1)[1].strip().rstrip("\n")
                # Reset all variables
                spdx_package.initialise()
                spdx_package.set_name(package)
                # Default type of component
                spdx_package.set_type("library")
                file_element = False
                element_name = package
            elif line_elements[0] == "PackageVersion":
                # Version may have ':' in version specifier
                version = line[16:].strip().rstrip("\n")
                spdx_package.set_version(version)
                # Assume ID is after name
                elements[spdx_id] = element_name
                if package in versions:
                    versions[package].append(version)
                else:
                    versions[package] = [version]
            elif line_elements[0] == "PackageFileName":
                filename = line_elements[1].strip().rstrip("\n")
                spdx_package.set_filename(filename)
            elif line_elements[0] == "PackageSupplier":
                if len(line_elements) > 2:
                    supplier_type = line_elements[1].strip()
                    # Capture all data after supplier type
                    supplier = (
                        line[line.find(supplier_type) + len(supplier_type) + 1 :]
                        .strip()
                        .rstrip("\n")
                    )
                else:
                    # No type specified
                    supplier_type = "UNKNOWN"
                    supplier = line_elements[1].strip().rstrip("\n")
                spdx_package.set_supplier(supplier_type, supplier)
            elif line_elements[0] == "PackageOriginator":
                if len(line_elements) > 2:
                    originator_type = line_elements[1].strip()
                    originator = line_elements[2].strip().rstrip("\n")
                else:
                    # No type specified
                    originator_type = "UNKNOWN"
                    originator = line_elements[1].strip().rstrip("\n")
                spdx_package.set_originator(originator_type, originator)
            elif line_elements[0] == "PrimaryPackagePurpose":
                package_type = line_elements[1]
                spdx_package.set_type(package_type)
            elif line_elements[0] == "PackageDownloadLocation":
                downloadlocation = line[24:].strip().rstrip("\n")
                spdx_package.set_downloadlocation(downloadlocation)
            elif line_elements[0] == "FilesAnalyzed":
                file_analysis = line_elements[1].strip().rstrip("\n")
                spdx_package.set_filesanalysis(file_analysis)
            elif line_elements[0] == "PackageChecksum":
                checksum_type = line_elements[1]
                checksum = line_elements[2].strip().rstrip("\n")
                spdx_package.set_checksum(checksum_type, checksum)
            elif line_elements[0] == "PackageHomePage":
                homepage = line[17:].strip().rstrip("\n")
                spdx_package.set_homepage(homepage)
            elif line_elements[0] == "PackageSourceInfo":
                sourceinfo = extracted_data
                spdx_package.set_sourceinfo(sourceinfo)
            elif line_elements[0] == "PackageLicenseConcluded":
                license_concluded = line_elements[1].strip().rstrip("\n")
                spdx_package.set_licenseconcluded(
                    self._validate_license(license_concluded)
                )
            elif line_elements[0] == "PackageLicenseDeclared":
                license_declared = line_elements[1].strip().rstrip("\n")
                spdx_package.set_licensedeclared(
                    self._validate_license(license_declared)
                )
            elif line_elements[0] == "PackageLicenseComments":
                license_comments = extracted_data
                spdx_package.set_licensecomments(license_comments)
            elif line_elements[0] == "PackageLicenseInfoFromFiles":
                license_info = line_elements[1].strip().rstrip("\n")
                spdx_package.set_licenseinfoinfiles(license_info)
            elif line_elements[0] == "PackageCopyrightText":
                copyright_text = extracted_data
                spdx_package.set_copyrighttext(copyright_text)
            elif line_elements[0] == "PackageComment":
                comments = extracted_data
                spdx_package.set_comment(comments)
            elif line_elements[0] == "PackageSummary":
                summary = extracted_data
                spdx_package.set_summary(summary)
            elif line_elements[0] == "PackageDescription":
                description = extracted_data
                spdx_package.set_description(description)
            elif line_elements[0] == "PackageAttributionText":
                attribute_value = extracted_data
                spdx_package.set_attribution(attribute_value)
            elif line_elements[0] == "BuiltDate":
                date = line_elements[1].strip().rstrip("\n")
                spdx_package.set_value("build_date", date)
            elif line_elements[0] == "ReleaseDate":
                date = line_elements[1].strip().rstrip("\n")
                spdx_package.set_value("release_date", date)
            elif line_elements[0] == "ValidUntilDate":
                date = line_elements[1].strip().rstrip("\n")
                spdx_package.set_value("valid_until_date", date)
            elif line_elements[0] == "ExternalRef":
                # Format is TAG CATEGORY TYPE LOCATOR
                # Need all data after type which may contain ':'
                # Therefore capture all data after Tag
                ext_elements = line.split("ExternalRef:", 1)[1].strip().rstrip("\n")
                ref_category = ext_elements.split()[0]
                ref_type = self._normalise_ref_type(ext_elements.split()[1])
                ref_locator = ext_elements.split()[2]
                if ref_type == "purl":
                    # Validate purl
                    purl_validator = SBOMIdentifier(ref_locator)
                    if not purl_validator.validate():
                        # correct PURL value
                        ref_locator = purl_validator.fix()
                spdx_package.set_externalreference(ref_category, ref_type, ref_locator)
            elif line_elements[0] == "Relationship":
                # Format is TAG SOURCE TYPE TARGET
                relationship_elements = (
                    line.split("Relationship:", 1)[1].strip().rstrip("\n")
                )
                source = relationship_elements.split()[0]
                type = relationship_elements.split()[1]
                target = relationship_elements.split()[2]
                spdx_relationship.initialise()
                spdx_relationship.set_relationship(source, type, target)
                relationships.append(spdx_relationship.get_relationship())
            elif line_elements[0] == "LicenseID":
                # check if currently
                if spdx_licenses.get_id() is not None:
                    self.user_licences.append(spdx_licenses.get_license())
                    spdx_licenses.initialise()
                license_id = line_elements[1].strip().rstrip("\n")
                spdx_licenses.set_id(license_id)
            elif line_elements[0] == "LicenseName":
                license_name = line_elements[1].strip().rstrip("\n")
                spdx_licenses.set_name(license_name)
            elif line_elements[0] == "LicenseComment":
                license_comment = line_elements[1].strip().rstrip("\n")
                spdx_licenses.set_value("comment", license_comment)
            elif line_elements[0] == "ExtractedText":
                license_text = extracted_data
                spdx_licenses.set_value("text", license_text)

            i += 1
        # Save last package/file/license
        if file is not None and file not in files:
            # Save file metadata
            files[file] = spdx_file.get_file()
        if package is not None:
            # Save package metadata
            package_tuple = (package, str(version), spdx_id)
            if package_tuple in packages:
                if self.debug:
                    print(f"Duplicate package detected {package} {version}")
            else:
                packages[package_tuple] = spdx_package.get_package()
        if spdx_licenses.get_id() is not None:
            self.user_licences.append(spdx_licenses.get_license())
        self.parsed["document"] = spdx_document
        self.parsed["files"] = files
        self.parsed["packages"] = packages
        self.parsed["relationships"] = self._transform_relationship(
            relationships, elements
        )
        self.parsed["vulnerabilities"] = self.vulnerabilities
        self.parsed["services"] = self.services
        self.parsed["licences"] = self.user_licences
        return self.parsed
        # return (
        #     spdx_document,
        #     files,
        #     packages,
        #     self._transform_relationship(relationships, elements),
        #     self.vulnerabilities,
        #     self.services,
        #     self.user_licences,
        # )

    def _parse_spdx_data(self, data):
        packages = {}
        spdx_package = SBOMPackage()
        files = {}
        spdx_file = SBOMFile()
        relationships = []
        spdx_relationship = SBOMRelationship()
        spdx_licenses = SBOMLicense()
        spdx_licenses.initialise()
        # Maintain mapping of document/file/package ids to names
        elements = {}
        spdx_document = SBOMDocument()
        # Check valid SPDX JSON file (and not CycloneDX)
        spdx_json_file = data.get("spdxVersion", False)
        if spdx_json_file:
            spdx_document.set_version(data["spdxVersion"])
            spdx_document.set_id(data["SPDXID"])
            spdx_document.set_datalicense(data["dataLicense"])
            if "licenseListVersion" in data:
                spdx_document.set_licenselist(data["licenseListVersion"])
            spdx_document.set_type("spdx")
            spdx_document.set_name(data["name"])
            spdx_document.set_value("uuid", data["documentNamespace"])
            # Process Creation Info
            spdx_document.set_created(data["creationInfo"]["created"])
            # Potentially multiple entries
            for creator in data["creationInfo"]["creators"]:
                creator_entry = creator.split(":")
                if creator_entry[0] == "Organization":
                    spdx_document.set_value("metadata_supplier", creator_entry[1])
                else:
                    spdx_document.set_creator(creator_entry[0], creator_entry[1])
            if "comment" in data["creationInfo"]:
                lifecycle = self.get_lifecycle(data["creationInfo"]["comment"])
                if lifecycle is not None:
                    spdx_document.set_value("lifecycle", lifecycle)
            elements[data["SPDXID"]] = data["name"]
            if "hasExtractedLicensingInfos" in data:
                for e in data["hasExtractedLicensingInfos"]:
                    spdx_licenses.initialise()
                    if "name" in e:
                        spdx_licenses.set_name(e["name"])
                    if "licenseId":
                        spdx_licenses.set_id(e["licenseId"])
                    if "extractedText" in e:
                        spdx_licenses.set_value("text", e["extractedText"])
                    if "comment" in e:
                        spdx_licenses.set_value("comment", e["comment"])
                    self.user_licences.append(spdx_licenses.get_license())
            if "files" in data:
                for d in data["files"]:
                    spdx_file.initialise()
                    filename = d["fileName"]
                    spdx_file.set_name(filename)
                    id = d["SPDXID"]
                    spdx_file.set_id(id)
                    elements[id] = filename
                    try:
                        if "checksums" in d:
                            # Potentially multiple entries
                            for checksum in d["checksums"]:
                                spdx_file.set_checksum(
                                    checksum["algorithm"], checksum["checksumValue"]
                                )
                        if "fileTypes" in d:
                            # Potentially multiple entries
                            for filetype in d["fileTypes"]:
                                spdx_file.set_filetype(filetype)
                        if "licenseConcluded" in d:
                            spdx_file.set_licenseconcluded(
                                self._validate_license(d["licenseConcluded"])
                            )
                        if "copyrightText" in d:
                            spdx_file.set_copyrighttext(d["copyrightText"])
                        if "comment" in d:
                            spdx_file.set_comment(d["comment"])
                        if filename not in files:
                            # Save file metadata
                            files[filename] = spdx_file.get_file()
                    except KeyError as e:
                        print(f"{e} Unable to store file info: {filename}")
                        raise SBOMParserException(
                            f"SPDX: Key Error in processing SBOM {filename}"
                        )
            if "packages" in data:
                for d in data["packages"]:
                    spdx_package.initialise()
                    package = d["name"]
                    spdx_package.set_name(package)
                    id = d["SPDXID"]
                    spdx_package.set_id(id)
                    elements[id] = package
                    # Default type of component
                    spdx_package.set_type("library")
                    try:
                        # Version info is not mandatory
                        version = d.get("versionInfo", None)
                        if version is not None:
                            spdx_package.set_version(version)
                        if "supplier" in d:
                            # Format is <supplier type>: <data> or NOASSERTION
                            supplier = d["supplier"].split(":")
                            # Check if type specified
                            if len(supplier) > 1:
                                supplier_type = supplier[0]
                                # Capture all data after supplier type
                                supplier_name = (
                                    d["supplier"][len(supplier_type) + 1 :]
                                    .strip()
                                    .rstrip("\n")
                                )
                            else:
                                # No type specified
                                supplier_type = "UNKNOWN"
                                supplier_name = supplier[0].strip().rstrip("\n")
                            spdx_package.set_supplier(supplier_type, supplier_name)
                        if "originator" in d:
                            originator = d["originator"].split(":")
                            # Type not always specified
                            if len(originator) == 2:
                                originator_type = originator[0]
                                originator_name = originator[1].strip().rstrip("\n")
                            else:
                                # No type specified
                                originator_type = "UNKNOWN"
                                originator_name = originator[0].strip().rstrip("\n")
                            spdx_package.set_originator(
                                originator_type, originator_name
                            )
                        if "filesAnalyzed" in d:
                            spdx_package.set_filesanalysis(d["filesAnalyzed"])
                        if "packageFileName" in d:
                            spdx_package.set_filename(d["packageFileName"])
                        if "homepage" in d:
                            spdx_package.set_homepage(d["homepage"])
                        if "primaryPackagePurpose" in d:
                            spdx_package.set_type(d["primaryPackagePurpose"])
                        if "checksums" in d:
                            # Potentially multiple entries
                            for checksum in d["checksums"]:
                                spdx_package.set_checksum(
                                    checksum["algorithm"], checksum["checksumValue"]
                                )
                        if "sourceInfo" in d:
                            spdx_package.set_sourceinfo(d["sourceInfo"])
                        if "licenseConcluded" in d:
                            spdx_package.set_licenseconcluded(
                                self._validate_license(d["licenseConcluded"])
                            )
                        if "licenseDeclared" in d:
                            spdx_package.set_licensedeclared(
                                self._validate_license(d["licenseDeclared"])
                            )
                        if "licenseComments" in d:
                            spdx_package.set_licensecomments(d["licenseComments"])
                        if "copyrightText" in d:
                            spdx_package.set_copyrighttext(d["copyrightText"])
                        if "downloadLocation" in d:
                            spdx_package.set_downloadlocation(d["downloadLocation"])
                        if "description" in d:
                            spdx_package.set_description(d["description"])
                        if "comment" in d:
                            spdx_package.set_comment(d["comment"])
                        if "summary" in d:
                            spdx_package.set_summary(d["summary"])
                        if "attribution" in d:
                            # Potentially multiple entries
                            for attribution in d["attribution"]:
                                spdx_package.set_attribution(attribution["value"])
                        if "builtDate" in d:
                            spdx_package.set_value("build_date", d["builtDate"])
                        if "releaseDate" in d:
                            spdx_package.set_value("release_date", d["releaseDate"])
                        if "validUntilDate" in d:
                            spdx_package.set_value(
                                "valid_until_date", d["validUntilDate"]
                            )
                        if "externalRefs" in d:
                            for ext_ref in d["externalRefs"]:
                                ref_type = ext_ref["referenceType"]
                                ref_locator = ext_ref["referenceLocator"]
                                if ref_type == "purl":
                                    # Validate purl
                                    purl_validator = SBOMIdentifier(ref_locator)
                                    if not purl_validator.validate():
                                        # correct PURL value
                                        ref_locator = purl_validator.fix()
                                spdx_package.set_externalreference(
                                    ext_ref["referenceCategory"],
                                    ref_type,
                                    ref_locator,
                                )
                        package_tuple = (package, str(version), id)
                        if package_tuple in packages:
                            if self.debug:
                                print(f"Duplicate package detected {package} {version}")
                        else:
                            packages[package_tuple] = spdx_package.get_package()
                    except KeyError as e:
                        print(f"{e} Unable to store package info: {package}")
                        raise SBOMParserException(
                            f"SPDX: Key Error in processing package {package} in SBOM"
                        )
            if "relationships" in data:
                for d in data["relationships"]:
                    spdx_relationship.initialise()
                    spdx_relationship.set_relationship(
                        d["spdxElementId"],
                        d["relationshipType"],
                        d["relatedSpdxElement"],
                    )
                    relationships.append(spdx_relationship.get_relationship())
            # documentDescribes is shorthand for DESCRIBES. Keep explicit
            # relationships in their original order and direction.
            targets = data.get("documentDescribes")
            if isinstance(targets, list) and targets:
                document_id = data["SPDXID"]
                missing = dict.fromkeys(t for t in targets if isinstance(t, str))
                for rel in relationships:
                    if rel["source"] == document_id and rel["type"] == "DESCRIBES":
                        missing.pop(rel["target"], None)
                    elif rel["target"] == document_id and rel["type"] == "DESCRIBED_BY":
                        missing.pop(rel["source"], None)
                for target in missing:
                    spdx_relationship.initialise()
                    spdx_relationship.set_relationship(document_id, "DESCRIBES", target)
                    relationships.append(spdx_relationship.get_relationship())
        self.parsed["document"] = spdx_document
        self.parsed["files"] = files
        self.parsed["packages"] = packages
        self.parsed["relationships"] = self._transform_relationship(
            relationships, elements
        )
        self.parsed["vulnerabilities"] = self.vulnerabilities
        self.parsed["services"] = self.services
        self.parsed["licences"] = self.user_licences
        return self.parsed
        # return (
        #     spdx_document,
        #     files,
        #     packages,
        #     self._transform_relationship(relationships, elements),
        #     self.vulnerabilities,
        #     self.services,
        #     self.user_licences,
        # )

    def _transform_relationship(self, relationship_list, element_mapping):
        # Translate element ids in each relationship to element name
        spdx_relationship = SBOMRelationship()
        relationships = []
        for rel in relationship_list:
            spdx_relationship.initialise()
            # Only process if relationship source and target have been identified
            if rel["source"] in element_mapping and rel["target"] in element_mapping:
                spdx_relationship.set_relationship(
                    element_mapping[rel["source"]],
                    rel["type"],
                    element_mapping[rel["target"]],
                )
                # Retain ids for look up
                spdx_relationship.set_relationship_id(rel["source"], rel["target"])
                relationships.append(spdx_relationship.get_relationship())
            else:
                # Elements not found
                # print(rel)
                # print(
                #     rel["source"] in element_mapping, rel["target"] in element_mapping
                # )
                pass
        return relationships

    def parse_spdx_rdf(self, lines: list[str]):
        # parses SPDX RDF BOM file extracting package name and version ONLY
        packages = {}
        package = ""
        for line in lines:
            if line.strip().startswith("<spdx:name>"):
                stripped_line = line.strip().rstrip("\n")
                package_match = re.search("<spdx:name>(.+?)</spdx:name>", stripped_line)
                if not package_match:
                    continue
                package = package_match.group(1)
                version = None
            elif line.strip().startswith("<spdx:versionInfo>"):
                stripped_line = line.strip().rstrip("\n")
                version_match = re.search(
                    "<spdx:versionInfo>(.+?)</spdx:versionInfo>", stripped_line
                )
                if not version_match:
                    continue
                version = version_match.group(1)
                packages[(package, str(version))] = {
                    "name": package,
                    "version": str(version),
                }
        # self.parsed["document"] = spdx_document
        # self.parsed["files"] = files
        self.parsed["packages"] = packages
        # self.parsed["relationships"] = self._transform_relationship(relationships, elements)
        self.parsed["vulnerabilities"] = self.vulnerabilities
        self.parsed["services"] = self.services
        self.parsed["licences"] = self.user_licences
        return self.parsed
        # return (
        #     {},
        #     {},
        #     packages,
        #     [],
        #     self.vulnerabilities,
        #     self.services,
        #     self.user_licences,
        # )

    def parse_spdx_xml(self, schema: str, packages_list: list):
        # parses SPDX XML BOM file extracting package name and version ONLY
        # XML is experimental in SPDX 2.x
        packages = {}
        # Extract package information
        for component in packages_list:
            package_match = component.find(schema + "name")
            if package_match is None:
                continue
            package = package_match.text
            if package is None:
                continue
            version_match = component.find(schema + "versionInfo")
            if version_match is None:
                continue
            version = version_match.text
            if version is None:
                continue
            packages[(package, str(version))] = {
                "name": package,
                "version": str(version),
            }
        # self.parsed["document"] = spdx_document
        # self.parsed["files"] = files
        self.parsed["packages"] = packages
        # self.parsed["relationships"] = self._transform_relationship(relationships, elements)
        self.parsed["vulnerabilities"] = self.vulnerabilities
        self.parsed["services"] = self.services
        self.parsed["licences"] = self.user_licences
        return self.parsed
        # return (
        #     {},
        #     {},
        #     packages,
        #     [],
        #     self.vulnerabilities,
        #     self.services,
        #     self.user_licences,
        # )

    def _create_user_defined_licence_id(self, licence):
        LICENSE_PREAMBLE = "LicenseRef-"
        if not licence.startswith(LICENSE_PREAMBLE):
            return f"{LICENSE_PREAMBLE}{licence.lower().replace(' ','-')}"
        return licence

    def _parse_spdx3_data(self, data):
        vuln_status = {
            "underInvestigationFor": "under_investigation",
            "doesNotAffect": "not_affected",
            "affects": "affected",
            "fixedIn": "fixed"
        }
        packages = {}
        spdx_package = SBOMPackage()
        files = {}
        spdx_file = SBOMFile()
        relationships = []
        spdx_relationship = SBOMRelationship()
        spdx_licenses = SBOMLicense()
        spdx_licenses.initialise()
        # Maintain mapping of document/file/package ids to names
        elements = {}
        processed_elements = {}
        spdx_document = SBOMDocument()
        doc_id = None
        agent = {}
        datalicence = None
        licence_expression = {}
        licence_list_version = None
        lifecycle = None
        specversion = "3.0.1"
        # Default creation time
        created = datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")
        vuln_info = Vulnerability(validation="spdx")

        for element in data:
            # Get type and identifier. Mulitple ways of specifying type and id!
            element_type = element.get("type")
            if element_type is None:
                element_type = element.get("@type")
            element_id = element.get("spdxId")
            if element_id is None:
                element_id = element.get("@id")
            if element_id not in processed_elements:
                processed_elements[element_id] = []
            if element_type in ["software_Package", "Package"]:
                processed_elements[element_id].append(element)
            elif element_type in ["software_File", "File"]:
                processed_elements[element_id].append(element)
            elif element_type == "Relationship":
                from_id = element.get("from")
                if from_id is not None:
                    if from_id not in processed_elements:
                        processed_elements[from_id] = []
                    processed_elements[from_id].append(element)
            elif element_type == "software_Sbom":
                name = element.get("name")
                elements[element_id] = name
                lifecycle_element = element.get("software_sbomType")
                for phase in lifecycle_element:
                    lifecycle = phase
            elif element_type == "SpdxDocument":
                document_name = element.get("name")
                doc_id = element_id
            elif element_type == "CreationInfo":
                specversion = element.get("specVersion")
                created = element.get("created")
            elif element_type in ["Person", "Organization", "Tool"]:
                name = element.get("name")
                if "externalIdentifier" in element:
                    identifier = element["externalIdentifier"][0]["identifier"]
                    name = f"{name} ({identifier})"
                agent[element_id] = (name, element_type)
            elif element_type == "AnyLicenseInfo":
                datalicence = element.get("name")
            elif element_type == "simplelicensing_LicenseExpression":
                licence_expression[element_id] = element.get(
                    "simplelicensing_licenseExpression"
                )
                if "simplelicensing_licenseListVersion" in element:
                    licence_list_version = element.get(
                        "simplelicensing_licenseListVersion"
                    )
            elif element_type == "expandedlicensing_ListedLicense":
                licence_expression[element_id] = element.get(
                    "simplelicensing_licenseText"
                )
            elif element_type == "expandedlicensing_ListedLicenseException":
                licence_expression[element_id] = element.get(
                    "expandedlicensing_additionText"
                )
            elif element_type == "expandedlicensing_WithAdditionOperator":
                licence_expression[element_id] = (
                    f'{licence_expression[element.get("expandedlicensing_subjectExtendableLicense")]} WITH {licence_expression[element.get("expandedlicensing_subjectAddition")]}'
                )
            elif element_type == "expandedlicensing_OrLaterOperator":
                licence_expression[element_id] = (
                    f'{licence_expression[element.get("expandedlicensing_subjectLicense")]}+'
                )
            elif element_type == "expandedlicensing_CustomLicense":
                licence_expression[element_id] = self._create_user_defined_licence_id(
                    element.get("name")
                )
            elif element_type in ["security_VexUnderInvestigationVulnAssessmentRelationship",
                                  "security_VexNotAffectedVulnAssessmentRelationship",
                                  "security_VexAffectedVulnAssessmentRelationship",
                                  "security_VexFixedVulnAssessmentRelationship"]:
                vuln_info.initialise()
                vuln_info.set_status(vuln_status[element["relationshipType"]])
                vuln_info.set_id(element["from"].replace("urn:spdx.dev:vuln-",""))
                # Get affected item
                if element["security_assessedElement"].startswith("urn:"):
                    assessed_element = element["security_assessedElement"].replace("urn:","").split("-")
                    name=assessed_element[1]
                    version=assessed_element[2]
                    if assessed_element[0] != "generic":
                        # Purl element
                        vuln_info.set_value("purl",f"pkg:{assessed_element[0]}/{name}@{version}")
                    vuln_info.set_name(name)
                    vuln_info.set_release(version)
                vuln_info.set_value("created", element["security_publishedTime"])
                if element.get("justificationType") is not None:
                    vuln_info.set_value("justification", element.get("justificationType"))
                if element.get("impactStatementTime") is not None:
                    vuln_info.set_value("action_timestamp", element.get("impactStatementTime"))
                if element.get("actionStatement") is not None:
                    vuln_info.set_value("comment", element.get("actionStatement"))
                    vuln_info.set_value("action_timestamp", element.get("actionStatementTime"))
                # Product information
                # for p in element["to"]:
                #     product = p.replace("urn:product-","").split("-")
                #     product_info={"name":product[0], "version": product[1]}
                self.vulnerabilities.append(vuln_info.get_vulnerability())
        # Look for metadata
        # Should always have softwareSbom element, but just in case...
        if doc_id is not None:
            spdx_document.set_version(specversion)
            spdx_document.set_id(doc_id)
            if datalicence is not None:
                spdx_document.set_datalicense(datalicence)
            if licence_list_version is not None:
                spdx_document.set_licenselist(licence_list_version)
            spdx_document.set_type("spdx")
            spdx_document.set_name(document_name)
            if lifecycle is not None:
                spdx_document.set_value("lifecycle", lifecycle)
            # Process Creation Info
            spdx_document.set_created(created)
            for creator_id, creator_info in agent.items():
                if creator_info[1] == "Tool":
                    spdx_document.set_creator(creator_info[1], creator_info[0])

        # Now process components
        for key, value in processed_elements.items():
            if len(value) > 0:
                spdx_file.initialise()
                spdx_package.initialise()
                declared_licence = concluded_licence = None
                for element in value:
                    element_type = element.get("type")
                    if element_type is None:
                        element_type = element.get("@type")
                    if element_type == "Relationship":
                        relation_type = element.get("relationshipType")
                        if relation_type in [
                            "hasDeclaredLicense",
                            "hasConcludedLicense",
                        ]:
                            relation_to = element.get("to")[0]
                            if relation_type == "hasDeclaredLicense":
                                declared_licence = relation_to
                            elif relation_type == "hasConcludedLicense":
                                concluded_licence = relation_to
                        else:
                            # Dependency relatiosnhip
                            spdx_relationship.initialise()
                            relation_type = (
                                "depends_on"
                                if relation_type == "dependsOn"
                                else relation_type
                            )
                            spdx_relationship.set_relationship(
                                key,
                                relation_type.upper(),
                                element.get("to")[0],
                            )
                            relationships.append(spdx_relationship.get_relationship())
                    elif element_type in ["software_File", "File"]:
                        name = element.get("name")
                        id = element.get("spdxId")
                        spdx_file.set_id(id)
                        elements[id] = name
                        spdx_file.set_name(name)
                        # Save file metadata
                        files[name] = spdx_file.get_file()
                    elif element_type in ["software_Package", "Package"]:
                        name = element.get("name")
                        id = element.get("spdxId")
                        spdx_package.set_id(id)
                        elements[id] = name
                        spdx_package.set_name(name)
                        version = element.get("software_packageVersion") or element.get(
                            "packageVersion"
                        )
                        if version is not None:
                            spdx_package.set_version(version)
                        download = element.get(
                            "software_downloadLocation"
                        ) or element.get("downloadLocation")
                        if download is not None:
                            spdx_package.set_downloadlocation(download)
                        homepage = element.get("software_homePage") or element.get(
                            "homePage"
                        )
                        if homepage is not None:
                            spdx_package.set_homepage(homepage)
                        description = element.get("description")
                        if description is not None:
                            spdx_package.set_description(description)
                        purpose = element.get("software_primaryPurpose") or element.get(
                            "primaryPurpose"
                        )
                        if purpose is not None:
                            spdx_package.set_type(purpose)
                        else:
                            # default
                            spdx_package.set_type("library")
                        copyright = element.get(
                            "software_copyrightText"
                        ) or element.get("copyrightText")
                        if copyright is not None:
                            spdx_package.set_copyrighttext(copyright)
                        supplier = element.get("suppliedBy")
                        if supplier is not None:
                            # Some SPDX3 documents have suppliedBy as a list
                            if type(supplier) is list:
                                supplier = supplier[0]
                            supplier_info = agent[supplier]
                            spdx_package.set_supplier(
                                supplier_info[1], supplier_info[0]
                            )
                        if "verifiedUsing" in element:
                            for checksum in element["verifiedUsing"]:
                                spdx_package.set_checksum(
                                    checksum["algorithm"].upper(), checksum["hashValue"]
                                )
                        if "externalIdentifier" in element:
                            for ext_ref in element["externalIdentifier"]:
                                # Could be a list of refs or an entry
                                if type(ext_ref) is dict:
                                    ref_type = self._normalise_ref_type(
                                        ext_ref.get("externalIdentifierType")
                                    )

                                    if ref_type is not None:
                                        ref_locator = ext_ref["identifier"]
                                        if ref_type == "packageUrl":
                                            # Validate purl
                                            purl_validator = SBOMIdentifier(ref_locator)
                                            if not purl_validator.validate():
                                                # correct PURL value
                                                ref_locator = purl_validator.fix()
                                            ref_type = "purl"
                                            category = "PACKAGE-MANAGER"
                                        elif ref_type.startswith("cpe"):
                                            ref_type = f"{ref_type}Type"
                                            category = "SECURITY"
                                        else:
                                            category = "OTHER"
                                        spdx_package.set_externalreference(
                                            category,
                                            ref_type,
                                            ref_locator,
                                        )
                        if "software_packageUrl" in element or "packageUrl" in element:
                            spdx_package.set_externalreference(
                                "PACKAGE-MANAGER",
                                "purl",
                                element.get("software_packageUrl")
                                or element.get("packageUrl"),
                            )
                        if "extension" in element:
                            # Handle properties
                            for extension in element["extension"]:
                                for property in extension["extension_cdxProperty"]:
                                    spdx_package.set_property(
                                        property["extension_cdxPropName"],
                                        property["extension_cdxPropValue"],
                                    )
                        # TODO add more attributes
                if declared_licence is not None:
                    if "NoAssertionLicense" in declared_licence:
                        spdx_package.set_licensedeclared("NOASSERTION")
                    elif "NoneLicense" in declared_licence:
                        spdx_package.set_licensedeclared("NOASSERTION")
                    else:
                        if spdx_package.get_name() is not None:
                            spdx_package.set_licensedeclared(
                                self._validate_license(
                                    licence_expression[declared_licence]
                                )
                            )
                if concluded_licence is not None:
                    if "NoAssertionLicense" in concluded_licence:
                        spdx_package.set_licenseconcluded("NOASSERTION")
                    elif "NoneLicense" in concluded_licence:
                        spdx_package.set_licensedeclared("NOASSERTION")
                    else:
                        if spdx_package.get_name() is not None:
                            spdx_package.set_licenseconcluded(
                                self._validate_license(
                                    licence_expression[concluded_licence]
                                )
                            )
                if spdx_package.get_name() is not None:
                    package_tuple = (name, str(version), id)
                    if package_tuple in packages:
                        if self.debug:
                            print(f"Duplicate package detected {name} {version}")
                    else:
                        packages[package_tuple] = spdx_package.get_package()
        self.parsed["document"] = spdx_document
        self.parsed["files"] = files
        self.parsed["packages"] = packages
        self.parsed["relationships"] = self._transform_relationship(
            relationships, elements
        )
        self.parsed["vulnerabilities"] = self.vulnerabilities
        self.parsed["services"] = self.services
        self.parsed["licences"] = self.user_licences
        return self.parsed
        # return (
        #     spdx_document,
        #     files,
        #     packages,
        #     self._transform_relationship(relationships, elements),
        #     self.vulnerabilities,
        #     self.services,
        #     self.user_licences,
        # )
