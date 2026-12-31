# Copyright (C) 2023 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import json
import os
import re
import uuid

import defusedxml.ElementTree as ET

from lib4sbom.data.cryptography import SBOMCryptography
from lib4sbom.data.definition import SBOMDefinition
from lib4sbom.data.document import SBOMDocument
from lib4sbom.data.identifier import SBOMIdentifier
from lib4sbom.data.license import SBOMLicense
from lib4sbom.data.modelcard import ModelDataset, ModelGraphicset, SBOMModelCard
from lib4sbom.data.package import SBOMPackage
from lib4sbom.data.relationship import SBOMRelationship
from lib4sbom.data.service import SBOMService
from lib4sbom.data.vulnerability import Vulnerability
from lib4sbom.exception import SBOMParserException
from lib4sbom.license import LicenseScanner
from lib4sbom.sbom import ParserType


class CycloneDXParser:
    def __init__(self):
        self.debug = os.getenv("LIB4SBOM_DEBUG") is not None
        self.cyclonedx_package = SBOMPackage()
        self.packages = {}
        self.id = {}
        self.licences = []
        self.component_id = 0
        self.model_card = SBOMModelCard()
        self.crypto = SBOMCryptography()
        self.cyclonedx_version = None
        self.license_scanner = LicenseScanner()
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
        self.spdx_licenses = SBOMLicense()
        self.spdx_licenses.initialise()

    def parse(self, sbom_string: str, parser_type: ParserType = None):
        """parses CycloneDX BOM string extracting package name, version and license"""
        # Check for CycloneDX JSON
        if (
            parser_type == ParserType.CYCLONEDX_JSON
            or parser_type == ParserType.JSON
            or sbom_string.startswith("{")
        ):
            try:
                sbom_dict = json.loads(sbom_string)
                if sbom_dict["bomFormat"] == "CycloneDX":
                    return self.parse_cyclonedx_json(sbom_dict)
            except json.JSONDecodeError:
                # Unable to process file. Probably not a JSON file
                raise SBOMParserException("CycloneDX: JSON file unable to be processed")
            except KeyError:
                pass

        # Check for CycloneDX XML
        if parser_type == ParserType.CYCLONEDX_XML or sbom_string.startswith("<"):
            try:
                root = ET.fromstring(sbom_string)
                if "cyclonedx" in root.tag:
                    return self.parse_cyclonedx_xml(root)
            except ET.ParseError:
                pass

        return self.parsed
        # return {}, {}, {}, [], [], [], []

    def _governance_element(self, element):
        elements = []
        for item in element:
            entry = {}
            if "organization" in item:
                if "name" in item["organization"]:
                    entry["organization"] = item["organization"]["name"]
            if "contact" in item:
                if "email" in item["contact"]:
                    entry["contact"] = item["contact"]["email"]
            if len(entry) > 0:
                elements.append(entry)
        return elements

    def _cyclonedx_15(self):
        # utility for features introduced in version 1.5
        return self.cyclonedx_version in ["1.5", "1.6", "1.7"]

    def _cyclonedx_16(self):
        # utility for features introduced in version 1.6
        return self.cyclonedx_version in ["1.6", "1.7"]

    def _cyclonedx_17(self):
        # utility for features introduced in version 1.7
        return self.cyclonedx_version in ["1.7"]

    def _cyclonedx_mlmodel(self, d):
        # Machine learning model data
        self.model_card.initialise()
        if "bom-ref" in d["modelCard"]:
            self.model_card.set_id(d["modelCard"]["bom-ref"])
        if "modelParameters" in d["modelCard"]:
            if "approach" in d["modelCard"]["modelParameters"]:
                self.model_card.set_model_type(
                    d["modelCard"]["modelParameters"]["approach"]["type"]
                )
            if "task" in d["modelCard"]["modelParameters"]:
                self.model_card.set_task(d["modelCard"]["modelParameters"]["task"])
            if "architectureFamily" in d["modelCard"]["modelParameters"]:
                self.model_card.set_architecture(
                    d["modelCard"]["modelParameters"]["architectureFamily"]
                )
            if "modelArchitecture" in d["modelCard"]["modelParameters"]:
                self.model_card.set_model(
                    d["modelCard"]["modelParameters"]["modelArchitecture"]
                )
            if "datasets" in d["modelCard"]["modelParameters"]:
                for dataset in d["modelCard"]["modelParameters"]["datasets"]:
                    dataset_info = ModelDataset()
                    dataset_info.set_dataset_type(dataset["type"])
                    dataset_info.set_name(dataset["name"])
                    dataset_info.set_id(dataset.get("bom-ref"))
                    # Contents
                    if "contents" in dataset:
                        if "attachment" in dataset["contents"]:
                            dataset_info.set_contents(
                                dataset["contents"]["attachment"]["content"]
                            )
                        if "url" in dataset["contents"]:
                            dataset_info.set_contents(url=dataset["contents"]["url"])
                        if "properties" in dataset["contents"]:
                            for property in dataset["contents"]["properties"]:
                                dataset_info.set_content_property(
                                    property["name"], property["value"]
                                )
                    dataset_info.set_classification(dataset["classification"])
                    if "sensitiveData" in dataset:
                        dataset_info.set_sensitive_data(dataset["sensitiveData"])
                    # Graphics
                    if "graphics" in dataset:
                        graphicset = ModelGraphicset()
                        graphicset.set_description(dataset["graphics"]["description"])
                        for graphic in dataset["graphics"]["collection"]:
                            image = graphic["image"]
                            graphicset.add_image(
                                graphic.get("name"), image.get("content")
                            )
                        dataset_info.set_graphics(graphicset.get_graphicset())
                    if "description" in dataset:
                        dataset_info.set_description(dataset["description"])
                    # Governance
                    if "governance" in dataset:
                        if "custodians" in dataset["governance"]:
                            for entry in self._governance_element(
                                dataset["governance"]["custodians"]
                            ):
                                dataset_info.set_governance(custodian=entry)
                        if "stewards" in dataset["governance"]:
                            for entry in self._governance_element(
                                dataset["governance"]["stewards"]
                            ):
                                dataset_info.set_governance(steward=entry)
                        if "owners" in dataset["governance"]:
                            for entry in self._governance_element(
                                dataset["governance"]["owners"]
                            ):
                                dataset_info.set_governance(owner=entry)
                    self.model_card.set_dataset(dataset_info.get_dataset())
            if "inputs" in d["modelCard"]["modelParameters"]:
                for inputs in d["modelCard"]["modelParameters"]["inputs"]:
                    self.model_card.set_inputs(inputs["format"])
            if "outputs" in d["modelCard"]["modelParameters"]:
                for outputs in d["modelCard"]["modelParameters"]["outputs"]:
                    self.model_card.set_outputs(outputs["format"])
        if "quantitativeAnalysis" in d["modelCard"]:
            if "performanceMetrics" in d["modelCard"]["quantitativeAnalysis"]:
                for metric in d["modelCard"]["quantitativeAnalysis"][
                    "performanceMetrics"
                ]:
                    lowerbound = upperbound = None
                    if "confidenceInterval" in metric:
                        interval = metric["confidenceInterval"]
                        lowerbound = interval.get("lowerBound")
                        upperbound = interval.get("upperBound")
                    self.model_card.set_performance(
                        metric.get("type"),
                        metric.get("value"),
                        metric.get("slice"),
                        lowerbound,
                        upperbound,
                    )
            if "graphics" in d["modelCard"]["quantitativeAnalysis"]:
                graphicset = ModelGraphicset()
                if "description" in d["modelCard"]["quantitativeAnalysis"]["graphics"]:
                    graphicset.set_description(
                        d["modelCard"]["quantitativeAnalysis"]["graphics"][
                            "description"
                        ]
                    )
                if "collection" in d["modelCard"]["quantitativeAnalysis"]["graphics"]:
                    for graphic in d["modelCard"]["quantitativeAnalysis"]["graphics"][
                        "collection"
                    ]:
                        image = graphic["image"]
                        graphicset.add_image(graphic.get("name"), image.get("content"))
                self.model_card.set_graphics(graphicset.get_graphicset())
        if "considerations" in d["modelCard"]:
            if "users" in d["modelCard"]["considerations"]:
                for user in d["modelCard"]["considerations"]["users"]:
                    self.model_card.set_user(user)
            if "useCases" in d["modelCard"]["considerations"]:
                for usecase in d["modelCard"]["considerations"]["useCases"]:
                    self.model_card.set_usecase(usecase)
            if "technicalLimitations" in d["modelCard"]["considerations"]:
                for limitation in d["modelCard"]["considerations"][
                    "technicalLimitations"
                ]:
                    self.model_card.set_limitation(limitation)
            if "performanceTradeoffs" in d["modelCard"]["considerations"]:
                for tradeoff in d["modelCard"]["considerations"][
                    "performanceTradeoffs"
                ]:
                    self.model_card.set_tradeoff(tradeoff)
            if "ethicalConsiderations" in d["modelCard"]["considerations"]:
                for consideration in d["modelCard"]["considerations"][
                    "ethicalConsiderations"
                ]:
                    self.model_card.set_ethicalrisk(
                        consideration.get("name"),
                        consideration.get("mitigationStrategy"),
                    )
            if "fairnessAssessments" in d["modelCard"]["considerations"]:
                for assessment in d["modelCard"]["considerations"][
                    "fairnessAssessments"
                ]:
                    self.model_card.set_fairness(
                        assessment["groupAtRisk"],
                        assessment["benefits"],
                        assessment["harms"],
                        assessment["mitigationStrategy"],
                    )
        if "properties" in d["modelCard"]:
            # Potentially multiple entries
            for property in d["modelCard"]["properties"]:
                self.model_card.set_property(property["name"], property["value"])

    def _cyclonedx_crypto(self, d):
        # Process crypto asset
        self.crypto.initialise()
        asset_type = d.get("assetType")
        keymap = []
        if asset_type == "algorithm":
            alg_properties = d.get("algorithmProperties")
            if alg_properties is not None:
                for key, value in alg_properties.items():
                    if key == "primitive":
                        self.crypto.set_type(asset_type, value)
                    elif key == "algorithmFamily":
                        self.crypto.set_algorithm(value)
                    elif key == "parameterSetIdentifier":
                        self.crypto.set_keysize(value)
                    else:
                        self.crypto.set_value(key, value)
        elif asset_type == "certificate":
            certificate_properties = d.get("certificateProperties")
            if certificate_properties is not None:
                self.crypto.set_type(asset_type)
                subject = issuer = None
                if "subjectName" in certificate_properties:
                    subject = certificate_properties["subjectName"]
                    keymap.append("subjectName")
                if "issuerName" in certificate_properties:
                    issuer = certificate_properties["issuerName"]
                    keymap.append("issuertName")
                if subject is not None or issuer is not None:
                    self.crypto.set_certificate(subject=subject, issuer=issuer)
                if "certificateFormat" in certificate_properties:
                    self.crypto.set_format(certificate_properties["certificateFormat"])
                    keymap.append("certificateFormat")
                if "certificateState" in certificate_properties:
                    self.crypto.set_state(certificate_properties["certificateState"])
                    keymap.append("certificateState")
                # Date handling
                event_mapping = {
                    "creationDate": "create",
                    "activationDate": "activate",
                    "deactivationDate": "deactivate",
                    "revocationDate": "revoke",
                    "destructionDate": "destroy",
                }
                for date_event in event_mapping.keys():
                    if date_event in certificate_properties:
                        self.crypto.set_date(
                            event_mapping[date_event],
                            certificate_properties[date_event],
                        )
                        keymap.append(date_event)
                if "relatedCryptographicAssets" in certificate_properties:
                    for asset in certificate_properties["relatedCryptographicAssets"]:
                        self.crypto.set_asset(asset["type"], asset["ref"])
                    keymap.append("relatedCryptographicAssets")
                for key, value in certificate_properties.items():
                    if key not in keymap:
                        self.crypto.set_value(key, value)
        elif asset_type == "protocol":
            protocol_properties = d.get("protocolProperties")
            if protocol_properties is not None:
                if "type" in protocol_properties:
                    self.crypto.set_type(asset_type, protocol_properties["type"])
                    keymap.append("type")
                if "version" in protocol_properties:
                    self.crypto.set_version(protocol_properties["version"])
                    keymap.append("version")
                if "relatedCryptographicAssets" in protocol_properties:
                    for asset in protocol_properties["relatedCryptographicAssets"]:
                        self.crypto.set_asset(asset["type"], asset["ref"])
                    keymap.append("relatedCryptographicAssets")
                for key, value in protocol_properties.items():
                    if key not in keymap:
                        self.crypto.set_value(key, value)
        elif asset_type == "related-crypto-material":
            material_properties = d.get("relatedCryptoMaterialProperties")
            if material_properties is not None:
                if "type" in material_properties:
                    self.crypto.set_type(asset_type, material_properties["type"])
                    keymap.append("type")
                if "value" in material_properties:
                    self.crypto.set_value("value", material_properties["value"])
                    keymap.append("value")
                if "size" in material_properties:
                    self.crypto.set_keysize(material_properties["size"])
                    keymap.append("size")
                if "format" in material_properties:
                    self.crypto.set_format(material_properties["format"])
                    keymap.append("format")
                if "state" in material_properties:
                    self.crypto.set_state(material_properties["state"])
                    keymap.append("state")
                # Date handling
                event_mapping = {
                    "creationDate": "create",
                    "activationDate": "activate",
                    "updateDate": "update",
                    "rexpirationDate": "expire",
                }
                for date_event in event_mapping.keys():
                    if date_event in material_properties:
                        self.crypto.set_date(
                            event_mapping[date_event], material_properties[date_event]
                        )
                        keymap.append(date_event)
                if "relatedCryptographicAssets" in material_properties:
                    for asset in material_properties["relatedCryptographicAssets"]:
                        self.crypto.set_asset(asset["type"], asset["ref"])
                    keymap.append("relatedCryptographicAssets")
                for key, value in material_properties.items():
                    if key not in keymap:
                        self.crypto.set_value(key, value)
        if "oid" in d:
            self.crypto.set_oid(d["oid"])

    def _license_conjunction(self, license_data):
        licenses = []
        for license_info in license_data:
            license = license_info.get("expression")
            if license is None:
                license = license_info.get("id")
            if license is None:
                license = license_info.get("name")
            licenses.append(license)
        return self.license_scanner.license_conjunction(licenses)

    def process_license(self, license_element):
        license_info = []
        for license in license_element:
            if "license" in license:
                # Potentially multiple licenses
                # At least one of id or name must be specified
                id = name = None
                if "id" in license["license"]:
                    # A valid SPDX Id
                    id = license["license"]["id"]
                if "name" in license["license"]:
                    name = license["license"]["name"]
                    # check if the name is really an id!
                    # id = self.license_scanner.find_license_id(name)
                    # if len(id) > 0:
                    #     license["license"]["id"] = id
                    #     # license["license"]["name"] = (
                    #     #     self.license_scanner.get_license_name(id)
                    #     # )
                if id is None and name is None:
                    print(
                        f"[ERROR] Invalid license specified {license} - missing id or name."
                    )
                else:
                    license_info.append(license["license"])
            else:
                # SPDX License expression - can only have one instance
                if len(license_info) > 0:
                    print(
                        f"[ERROR] Invalid license specified {license}  - only one SPDX expression allowed."
                    )
                else:
                    license_type = None
                    license_identity = None
                    if "expression" in license:
                        license_identity = license["expression"]
                    if "acknowledgement" in license:
                        license_type = license["acknowledgement"]
                    if license_identity is None:
                        print(
                            f"[ERROR] Invalid license specified {license}  - expression missing."
                        )
                    else:
                        license_info.append(
                            {
                                "expression": license_identity,
                                "acknowledgement": license_type,
                            }
                        )
        return license_info

    def _cyclondex_component(self, d):
        self.cyclonedx_package.initialise()
        self.component_id = self.component_id + 1
        if d["type"] in [
            "application",
            "framework",
            "library",
            "container",
            "platform",
            "operating-system",
            "device",
            "device-driver",
            "firmware",
            "file",
            "machine-learning-model",
            "data",
            "cryptographic-asset",
        ]:
            package = d["name"]
            self.cyclonedx_package.set_name(package)
            if "version" in d:
                version = str(d["version"])
                self.cyclonedx_package.set_version(version)
            else:
                if self.debug:
                    print(f"[ERROR] Version not specified for {package}")
                version = "MISSING"
            # Record type of component
            self.cyclonedx_package.set_type(d["type"])
            # If bom-ref not present, auto generate one
            bom_ref = d.get("bom-ref", f"CycloneDX-Component-{self.component_id}")
            self.cyclonedx_package.set_value("bom-ref", bom_ref)
            if "supplier" in d:
                # Assume that this refers to an organisation
                supplier_name = ""
                if "name" in d["supplier"]:
                    supplier_name = d["supplier"]["name"]
                elif "url" in d["supplier"]:
                    for u in d["supplier"]["url"]:
                        supplier_name = u
                # Check for contact details (email)
                if "contact" in d["supplier"]:
                    for contact in d["supplier"]["contact"]:
                        if "email" in contact:
                            supplier_name = f'{supplier_name} ({contact["email"]})'
                if len(supplier_name) > 0:
                    self.cyclonedx_package.set_supplier("Organization", supplier_name)
            if "author" in d:
                # Assume that this refers to an individual
                self.cyclonedx_package.set_originator("Person", d["author"])
            if "authors" in d:
                # Assume that this refers to an individual
                for author in d["authors"]:
                    if "name" in author:
                        self.cyclonedx_package.set_originator("Person", author["name"])
            if "description" in d:
                self.cyclonedx_package.set_description(d["description"])
            if "hashes" in d:
                # Potentially multiple entries
                for checksum in d["hashes"]:
                    self.cyclonedx_package.set_checksum(
                        checksum["alg"].replace("SHA-", "SHA"), checksum["content"]
                    )
            license_data = None
            # Multiple ways of defining license data
            if "licenses" in d:
                license_data = self.process_license(d["licenses"])
            elif "evidence" in d:
                if "licenses" in d["evidence"]:
                    license_data = self.process_license(d["evidence"]["licenses"])
            if license_data is not None and len(license_data) > 0:
                # Multiple ways of defining licenses
                for license_info in license_data:
                    name = None
                    license = license_info.get("expression")
                    if license is None:
                        license = license_info.get("id")
                        if license is None:
                            license = license_info.get("name")
                            name = license
                        else:
                            name = license_info.get("name")
                    acknowledgement = license_info.get("acknowledgement")
                    licensetext = license_info.get("text")
                    if license is not None:
                        # CycloneDX 1.6 distinguishes between concluded and declared
                        if self._cyclonedx_16():
                            if acknowledgement is not None:
                                if acknowledgement == "concluded":
                                    self.cyclonedx_package.set_licenseconcluded(
                                        license, name
                                    )
                                else:
                                    self.cyclonedx_package.set_licensedeclared(
                                        license, name
                                    )
                            else:
                                self.cyclonedx_package.set_licenseconcluded(
                                    license, name
                                )
                                self.cyclonedx_package.set_licensedeclared(
                                    license, name
                                )
                        else:
                            # Assume License concluded is same as license declared
                            self.cyclonedx_package.set_licenseconcluded(license, name)
                            self.cyclonedx_package.set_licensedeclared(license, name)
                        if licensetext is not None:
                            self.cyclonedx_package.set_value(
                                "licensetext", licensetext.get("content")
                            )
                            # Save user defined licence
                            self.spdx_licenses.initialise()
                            if name is not None:
                                self.spdx_licenses.set_name(name)
                            # Don't set Id
                            # if license is not None:
                            #     self.spdx_licenses.set_id(license)
                            self.spdx_licenses.set_value(
                                "text", licensetext.get("content")
                            )
                            self.licences.append(self.spdx_licenses.get_license())
                if len(license_data) > 1:
                    license_expression = self._license_conjunction(license_data)
                    acknowledgements = {
                        license_info.get("acknowledgement")
                        for license_info in license_data
                    }
                    if license_expression is not None and len(acknowledgements) == 1:
                        self.cyclonedx_package.set_license_expression(
                            license_expression, acknowledgements.pop()
                        )
                    else:
                        self.cyclonedx_package.set_licenselist(license_data)
            # acknowledgement = None
            # multi_license_data = None
            # if "licenses" in d and len(d["licenses"]) > 0:
            #     license_data = d["licenses"][0]
            #     multi_license_data = d["licenses"]
            #     for l in d["licenses"]:
            #         id = name = text = url = ""
            #         if "id" in l["license"]:
            #             id = l["license"]["id"]
            #         if "name" in l["license"]:
            #             name = l["license"]["name"]
            #         if "text" in l["license"]:
            #             name = l["license"]["text"]["content"]
            #         if "url" in l["license"]:
            #             url = l["license"]["url"]
            # elif "evidence" in d:
            #     if "licenses" in d["evidence"]:
            #         if len(d["evidence"]["licenses"]) > 0:
            #             license_data = d["evidence"]["licenses"][0]
            # if license_data is not None:
            #     # Multiple ways of defining licenses
            #     license = None
            #     if "license" in license_data:
            #         if "id" in license_data["license"]:
            #             license = license_data["license"]["id"]
            #         elif "name" in license_data["license"]:
            #             license = license_data["license"]["name"]
            #         elif "expression" in license_data["license"]:
            #             license = license_data["license"]["expression"]
            #         if "acknowledgement" in license_data["license"]:
            #             acknowledgement = license_data["license"]["acknowledgement"]
            #     elif "expression" in license_data:
            #         license = license_data["expression"]
            #     if license is not None:
            #         # Assume License concluded is same as license declared
            #         # CycloneDX distinguishes between concluded and declared
            #         if self._cyclonedx_16():
            #             if acknowledgement is not None:
            #                 if acknowledgement == "concluded":
            #                     self.cyclonedx_package.set_licenseconcluded(license)
            #                 else:
            #                     self.cyclonedx_package.set_licensedeclared(license)
            #             else:
            #                 self.cyclonedx_package.set_licenseconcluded(license)
            #                 self.cyclonedx_package.set_licensedeclared(license)
            #         else:
            #             self.cyclonedx_package.set_licenseconcluded(license)
            #             self.cyclonedx_package.set_licensedeclared(license)
            # if multi_license_data is not None:
            #     self.cyclonedx_package.set_licenselist(multi_license_data)
            if "copyright" in d:
                self.cyclonedx_package.set_copyrighttext(d["copyright"])
            if "cpe" in d:
                if d["cpe"].lower().startswith("cpe:2.3"):
                    self.cyclonedx_package.set_cpe(d["cpe"])
                elif d["cpe"].lower().startswith("cpe:/"):
                    self.cyclonedx_package.set_cpe(d["cpe"], cpetype="cpe22Type")
            if "purl" in d:
                # Validate purl
                purl_validator = SBOMIdentifier(d["purl"])
                if purl_validator.validate():
                    self.cyclonedx_package.set_purl(d["purl"])
                else:
                    self.cyclonedx_package.set_purl(purl_validator.fix())
                    # Add comment
                    self.cyclonedx_package.set_property(
                        "PURL Comments", f'{d["purl"]} is not a valid PURL'
                    )
            if "group" in d:
                self.cyclonedx_package.set_value("group", d["group"])
            if "evidence" in d:
                evidence = d["evidence"]
                if evidence.get("occurrences") is not None:
                    for occurrence in evidence["occurrences"]:
                        self.cyclonedx_package.set_evidence(occurrence["location"])
            if "properties" in d:
                # Potentially multiple entries
                for property in d["properties"]:
                    if property["name"] == "release_date":
                        self.cyclonedx_package.set_value(
                            "release_date", property["value"]
                        )
                    elif property["name"] == "build_date":
                        self.cyclonedx_package.set_value(
                            "build_date", property["value"]
                        )
                    elif property["name"] == "valid_until_date":
                        self.cyclonedx_package.set_value(
                            "valid_until_date", property["value"]
                        )
                    else:
                        self.cyclonedx_package.set_property(
                            property["name"], property["value"]
                        )
            if "tags" in d:
                # Potentially multiple entries
                for tag in d["tags"]:
                    self.cyclonedx_package.set_tag(tag)
            if "externalReferences" in d:
                # Potentially multiple entries
                for reference in d["externalReferences"]:
                    ref_type = reference["type"]
                    ref_url = reference["url"]
                    # Try to map type to package element
                    if ref_type == "website":
                        self.cyclonedx_package.set_homepage(ref_url)
                    elif ref_type == "distribution":
                        self.cyclonedx_package.set_downloadlocation(ref_url)
                    else:
                        self.cyclonedx_package.set_externalreference(
                            "OTHER", ref_type, ref_url
                        )
            if "modelCard" in d:
                self._cyclonedx_mlmodel(d)
                self.cyclonedx_package.set_value(
                    "modelCard", self.model_card.get_modelcard()
                )
            if "cryptoProperties" in d:
                self._cyclonedx_crypto(d["cryptoProperties"])
                self.cyclonedx_package.set_value(
                    "crypto", self.crypto.get_cryptography()
                )
            # Save package metadata
            self.packages[(package, version)] = self.cyclonedx_package.get_package()
            self.id[bom_ref] = package
            # Handle component assemblies
            if "components" in d:
                for component in d["components"]:
                    self._cyclondex_component(component)

    def _validate_serial_number(self, serial_number):
        # Ensure serial number conforms with CycloneDX specification
        URN_UUID_RE = re.compile(
            r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
        )
        if isinstance(serial_number, str) and URN_UUID_RE.fullmatch(serial_number):
            return serial_number
        # Invalid serial number, so create a valid one
        return "urn:uuid:" + str(uuid.uuid4())

    def parse_cyclonedx_json(self, data: dict):
        """parses CycloneDX JSON BOM file extracting package name, version and license"""
        files = {}
        relationships = []
        vulnerabilities = []
        services = []
        definitions = []
        signature = {}
        cyclonedx_relationship = SBOMRelationship()
        cyclonedx_document = SBOMDocument()
        try:
            # Check valid CycloneDX JSON file (and not SPDX)
            cyclonedx_json_file = data.get("bomFormat", False)
            if cyclonedx_json_file:
                self.cyclonedx_version = data["specVersion"]
                cyclonedx_document.set_version(self.cyclonedx_version)
                cyclonedx_document.set_type("cyclonedx")
                cyclonedx_document.set_value(
                    "uuid", self._validate_serial_number(data.get("serialNumber"))
                )
                if "version" in data:
                    cyclonedx_document.set_value("bom_version", data["version"])
                else:
                    cyclonedx_document.set_value("bom_version", 1)
                if "metadata" in data:
                    if self.debug:
                        print("Processing Metadata")
                    if "timestamp" in data["metadata"]:
                        cyclonedx_document.set_created(data["metadata"]["timestamp"])
                    if "lifecycles" in data["metadata"]:
                        for lifecycle in data["metadata"]["lifecycles"]:
                            if "phase" in lifecycle:
                                cyclonedx_document.set_value(
                                    "lifecycle", lifecycle["phase"]
                                )
                    if "tools" in data["metadata"]:
                        if self._cyclonedx_15():
                            if "components" in data["metadata"]["tools"]:
                                for component in data["metadata"]["tools"][
                                    "components"
                                ]:
                                    name = component["name"]
                                    if "version" in component:
                                        name = f'{name}#{component["version"]}'
                                    cyclonedx_document.set_creator("tool", name)
                            else:
                                # This is the legacy interface which is deprecated.
                                if self.debug:
                                    print(
                                        "Legacy tool(s) specification still being used."
                                    )
                                if "components" in data["metadata"]["tools"][0]:
                                    name = ""
                                    if (
                                        "name"
                                        in data["metadata"]["tools"][0]["components"][0]
                                    ):
                                        name = data["metadata"]["tools"][0][
                                            "components"
                                        ][0]["name"]
                                    if (
                                        "version"
                                        in data["metadata"]["tools"][0]["components"][0]
                                    ):
                                        name = f'{name}#{data["metadata"]["tools"][0]["components"][0]["version"]}'
                                    cyclonedx_document.set_creator("tool", name)
                        else:
                            name = data["metadata"]["tools"][0]["name"]
                            if "version" in data["metadata"]["tools"]:
                                name = f'{name}#{data["metadata"]["tools"][0]["name"]}'
                            cyclonedx_document.set_creator("tool", name)
                    if "authors" in data["metadata"]:
                        for a in data["metadata"]["authors"]:
                            name = f'{a.get("name","")}#{a.get("email","")}'
                            if name != "#":
                                cyclonedx_document.set_creator("person", name)
                    if "component" in data["metadata"]:
                        component_name = data["metadata"]["component"]["name"]
                        cyclonedx_document.set_name(component_name)
                        component_type = data["metadata"]["component"]["type"]
                        cyclonedx_document.set_metadata_type(component_type)
                        if "bom-ref" in data["metadata"]["component"]:
                            bom_ref = data["metadata"]["component"]["bom-ref"]
                            cyclonedx_document.set_value("bom-ref", bom_ref)
                        else:
                            bom_ref = "CylconeDX-Component-0000"
                        self.id[bom_ref] = component_name
                        if "version" in data["metadata"]["component"]:
                            component_version = data["metadata"]["component"]["version"]
                            cyclonedx_document.set_value(
                                "metadata_version", component_version
                            )
                        if "supplier" in data["metadata"]["component"]:
                            supplier = data["metadata"]["component"]["supplier"]
                            cyclonedx_document.set_value(
                                "metadata_supplier", supplier["name"]
                            )
                        if "purl" in data["metadata"]["component"]:
                            purl = data["metadata"]["component"]["purl"]
                            cyclonedx_document.set_value("metadata_purl", purl)
                        if "description" in data["metadata"]["component"]:
                            description = data["metadata"]["component"]["description"]
                            cyclonedx_document.set_value("description", description)
                    if "properties" in data["metadata"]:
                        cyclonedx_document.set_value(
                            "property", data["metadata"]["properties"]
                        )
                    if "distributionConstraints" in data["metadata"]:
                        cyclonedx_document.set_value(
                            "distribution",
                            data["metadata"]["distributionConstraints"]["tlp"],
                        )
                    if self.debug:
                        print(cyclonedx_document)
                if "components" in data:
                    if self.debug:
                        print("Processing Components")
                    for d in data["components"]:
                        self._cyclondex_component(d)
                    if self.debug:
                        print(self.packages)
                if "dependencies" in data:
                    if self.debug:
                        print("Processing Dependencies")
                    root_ref = cyclonedx_document.get_value("bom-ref")
                    for d in data["dependencies"]:
                        source_id = d["ref"]
                        relationship_type = (
                            "DESCRIBES" if source_id == root_ref else "DEPENDS_ON"
                        )
                        # Get source name
                        source = None
                        if source_id in self.id:
                            source = self.id[source_id]
                        elif self.debug:
                            print(f"[ERROR] Unable to find {source_id}")
                        if source is not None and d.get("dependsOn") is not None:
                            for target_id in d["dependsOn"]:
                                if target_id in self.id:
                                    target = self.id[target_id]
                                    cyclonedx_relationship.initialise()
                                    cyclonedx_relationship.set_relationship(
                                        source, relationship_type, target
                                    )
                                    cyclonedx_relationship.set_relationship_id(
                                        source_id, target_id
                                    )
                                    relationships.append(
                                        cyclonedx_relationship.get_relationship()
                                    )
                                elif self.debug:
                                    print(f"[ERROR] Unable to find {target_id}")
                    if self.debug:
                        print(relationships)
                if "vulnerabilities" in data:
                    if self.debug:
                        print("Processing Vulnerabilities")
                    vuln_info = Vulnerability(validation="cyclonedx")
                    for vuln in data["vulnerabilities"]:
                        vuln_info.initialise()
                        if "bom-ref" in vuln:
                            vuln_info.set_value("bom-ref", vuln["bom-ref"])
                            if "@" in vuln["bom-ref"]:
                                component_info = vuln["bom-ref"].split("@")
                                vuln_info.set_value("product", component_info[0])
                                vuln_info.set_value("release", component_info[1])
                        vuln_info.set_id(vuln["id"])
                        if "source" in vuln:
                            if "name" in vuln["source"]:
                                vuln_info.set_value(
                                    "source-name", vuln["source"]["name"]
                                )
                            if "url" in vuln["source"]:
                                vuln_info.set_value("source-url", vuln["source"]["url"])
                        if "description" in vuln:
                            vuln_info.set_description(vuln["description"])
                        if "published" in vuln:
                            vuln_info.set_value("created", vuln["published"])
                        if "updated" in vuln:
                            vuln_info.set_value("updated", vuln["updated"])
                        if "analysis" in vuln:
                            if "state" in vuln["analysis"]:
                                vuln_info.set_value("status", vuln["analysis"]["state"])
                            if "detail" in vuln["analysis"]:
                                vuln_info.set_comment(vuln["analysis"]["detail"])
                            if "response" in vuln["analysis"]:
                                for r in vuln["analysis"]["response"]:
                                    vuln_info.set_remediation(r)
                            if "justification" in vuln["analysis"]:
                                vuln_info.set_value(
                                    "justification", vuln["analysis"]["justification"]
                                )
                        if "affects" in vuln:
                            for affect in vuln["affects"]:
                                if "ref" not in affect:
                                    # ref identifies the affected component
                                    continue
                                if "versions" in affect:
                                    versions = affect["versions"]
                                    if not isinstance(versions, list):
                                        # Historic format with a single version
                                        versions = [versions]
                                    # Each object has a version or a version range
                                    for version_data in versions:
                                        vuln_info.set_affects(
                                            affect["ref"],
                                            version_data.get("version"),
                                            version_range=version_data.get("range"),
                                            status=version_data.get("status"),
                                        )
                                else:
                                    vuln_info.set_affects(affect["ref"])
                        vulnerabilities.append(vuln_info.get_vulnerability())
                    if self.debug:
                        print(vulnerabilities)
                if "services" in data:
                    if self.debug:
                        print("Processing Services")
                    service_info = SBOMService()
                    service_id = 1
                    for service in data["services"]:
                        service_info.initialise()
                        service_info.set_id(
                            service.get("bom-ref", f"CycloneDX-Service-{service_id}")
                        )
                        service_info.set_name(service["name"])
                        if "version" in service:
                            service_info.set_version(service["version"])
                        if "description" in service:
                            service_info.set_description(service["description"])
                        if "provider" in service:
                            name = service["provider"].get("name", "")
                            url = ""
                            if "url" in service["provider"]:
                                for u in service["provider"]["url"]:
                                    url = u
                            contact = email = phone = ""
                            if "contact" in service["provider"]:
                                contact = service["provider"]["contact"].get("name", "")
                                email = service["provider"]["contact"].get("email", "")
                                phone = service["provider"]["contact"].get("phone", "")
                            service_info.set_provider(
                                name=name,
                                url=url,
                                contact=contact,
                                email=email,
                                phone=phone,
                            )
                        if "endpoints" in service:
                            for endpoint in service["endpoints"]:
                                service_info.set_endpoint(endpoint)
                        if "authenticated" in service:
                            service_info.set_value(
                                "authenticated", service["authenticated"]
                            )
                        if "x-trust-boundary" in service:
                            service_info.set_value(
                                "x-trust-boundary", service["x-trust-boundary"]
                            )
                        if "trustZone" in service:
                            service_info.set_value("trustZone", service["trustZone"])
                        if "data" in service:
                            for data_element in service["data"]:
                                flow = data_element.get("flow")
                                classification = data_element.get("classification")
                                name = data_element.get("name", "")
                                description = data_element.get("description", "")
                                service_info.set_data(
                                    flow,
                                    classification,
                                    name=name,
                                    description=description,
                                )
                        if "licenses" in service:
                            for license in service["licenses"]:
                                service_info.set_license(license["license"])
                        if "properties" in service:
                            for property in service["properties"]:
                                service_info.set_property(
                                    property["name"], property["value"]
                                )
                        if "externalreference" in service:
                            for reference in service["externalreference"]:
                                url = reference.get("url")
                                external_type = reference.get("type")
                                comment = reference.get("comment", "")
                                service_info.set_externalreference(
                                    url, external_type, comment=comment
                                )
                        services.append(service_info.get_service())
                        service_id = service_id + 1
                    if self.debug:
                        print(services)
                if "definitions" in data:
                    if self.debug:
                        print("Processing Definitions")
                    if "standards" in data["definitions"]:
                        definition_info = SBOMDefinition()
                        definition_id = 1
                        for definition in data["definitions"]["standards"]:
                            definition_info.initialise()
                            definition_info.set_id(
                                definition.get(
                                    "bom-ref", f"CycloneDX-Definition-{definition_id}"
                                )
                            )
                            definition_info.set_name(definition.get("name"))
                            definition_info.set_version(definition.get("version"))
                            definition_info.set_description(
                                definition.get("description")
                            )
                            definition_info.set_owner(definition.get("owner"))
                            if "requirements" in definition:
                                for requirement in definition["requirements"]:
                                    requirement_id = requirement.get("identifier")
                                    requirement_title = requirement.get("title")
                                    requirement_text = requirement.get("text")
                                    parent = requirement.get("parent")
                                    definition_info.set_requirement(
                                        requirement_id,
                                        requirement_title,
                                        requirement_text,
                                        parent,
                                    )
                            if "levels" in definition:
                                for level in definition["levels"]:
                                    level_id = level.get("identifier")
                                    level_title = level.get("title")
                                    level_description = level.get("description")
                                    level_requirements = level.get("requirements")
                                    definition_info.set_level(
                                        level_id,
                                        level_title,
                                        level_description,
                                        level_requirements,
                                    )
                            if "externalReferences" in definition:
                                for reference in definition["externalReferences"]:
                                    url = reference.get("url")
                                    external_type = reference.get("type")
                                    comment = reference.get("comment", "")
                                    definition_info.set_externalreference(
                                        external_type, url, comment=comment
                                    )
                            definitions.append(definition_info.get_definition())
                            definition_id = definition_id + 1
                        if self.debug:
                            print(definitions)
                if "signature" in data:
                    if self.debug:
                        print("Processing Signature")
                    signature = data["signature"]
                    if self.debug:
                        print(signature)
        except json.JSONDecodeError:
            # Unable to process file. Probably not a JSON file
            if self.debug:
                print("[ERROR] Unable to process file.")
            raise SBOMParserException("CycloneDX: JSON processing error")
        self.parsed["document"] = cyclonedx_document
        self.parsed["files"] = files
        self.parsed["packages"] = self.packages
        self.parsed["relationships"] = relationships
        self.parsed["vulnerabilities"] = vulnerabilities
        self.parsed["services"] = services
        self.parsed["licences"] = self.licences
        self.parsed["definitions"] = definitions
        self.parsed["signature"] = signature
        return self.parsed

    def _parse_component(self, component_element):
        """Parses a CycloneDX component element and returns a dictionary of its contents."""
        component = {}
        # Get the attributes of the component element.
        attributes = component_element.attrib
        # Add the attributes to the component dictionary.
        for attribute in attributes:
            component[attribute] = attributes[attribute]
        # Get the child elements of the component element.
        children = component_element.getchildren()
        # Iterate over the child elements of the component element.
        for child in children:
            # Get the tag name and text of the child element.
            tag = child.tag
            component[tag] = self._parse_dependencies(child)
        return component

    def parse_document_xml(self):
        cyclonedx_document = SBOMDocument()
        # Extract CycloneDX version from schema
        cyclonedx_version = self.schema.replace("}", "").split("/")[-1]
        cyclonedx_document.set_version(cyclonedx_version)
        cyclonedx_document.set_type("cyclonedx")
        cyclonedx_document.set_value(
            "uuid", self._validate_serial_number(self.root.get("serialNumber"))
        )
        cyclonedx_document.set_value("bom_version", self.root.get("version"))
        component_name = None
        bom_ref = None

        for metadata in self.root.findall(self.schema + "metadata"):
            timestamp = self._xml_component(metadata, "timestamp")
            if timestamp != "":
                cyclonedx_document.set_created(timestamp)
            for tools in metadata.findall(self.schema + "tools"):
                for tool in tools.findall(self.schema + "tool"):
                    name = self._xml_component(tool, "name")
                    version = self._xml_component(tool, "version")
                    cyclonedx_document.set_creator("tool", f"{name}#{version}")
            for authors in metadata.findall(self.schema + "authors"):
                for author in authors.findall(self.schema + "author"):
                    name = self._xml_component(author, "name")
                    email = self._xml_component(author, "email")
                    if email != "":
                        name = f"{name}#{email}"
                    cyclonedx_document.set_creator("person", name)
            for component in metadata.findall(self.schema + "component"):
                component_name = self._xml_component(component, "name")
                attrib = component.attrib
                bom_ref = attrib.get("bom-ref")
                cyclonedx_document.set_name(component_name)
            if component_name is not None and bom_ref is not None:
                cyclonedx_document.set_value("bom-ref", bom_ref)
                self.id[bom_ref] = component_name
        return cyclonedx_document

    def _xml_component(self, item, element):
        data = item.find(self.schema + element)
        if data is not None and data.text is not None:
            return data.text.strip()
        return ""

    def _xml_license_entry(self, license_element):
        license_info = {}
        license_id = self._xml_component(license_element, "id")
        license_name = self._xml_component(license_element, "name")
        if license_id != "":
            license_info["id"] = license_id
        elif license_name != "":
            license_info["name"] = license_name

        text_element = license_element.find(self.schema + "text")
        if text_element is not None:
            license_text = dict(text_element.attrib)
            license_text["content"] = text_element.text or ""
            license_info["text"] = license_text
        license_url = self._xml_component(license_element, "url")
        if license_url != "":
            license_info["url"] = license_url
        acknowledgement = license_element.get("acknowledgement")
        if acknowledgement is not None:
            license_info["acknowledgement"] = acknowledgement
        bom_ref = license_element.get("bom-ref")
        if bom_ref is not None:
            license_info["bom-ref"] = bom_ref
        return license_info

    def _parse_component_xml(self, component):
        self.cyclonedx_package.initialise()
        self.component_id = self.component_id + 1
        # Record type of component
        self.cyclonedx_package.set_type(component.attrib["type"])
        package = self._xml_component(component, "name")
        version = self._xml_component(component, "version")
        self.cyclonedx_package.set_name(package)
        self.cyclonedx_package.set_version(version)
        attrib = component.attrib
        bom_ref = attrib.get("bom-ref")
        if bom_ref is None:
            bom_ref = f"CycloneDX-Component-{self.component_id}"
        self.cyclonedx_package.set_value("bom-ref", bom_ref)
        for supplier in component.findall(self.schema + "supplier"):
            supplier_name = self._xml_component(supplier, "name")
            for element in supplier.findall(self.schema + "contact"):
                email = self._xml_component(element, "email")
                if email != "":
                    # contact_name = self._xml_component(element, "name")
                    supplier_name = f"{supplier_name} ({email})"
                    break
            self.cyclonedx_package.set_supplier("Organization", supplier_name)
        author = self._xml_component(component, "author")
        if author != "":
            # Assume that this refers to an individual
            self.cyclonedx_package.set_originator("Person", author)
        description = self._xml_component(component, "description")
        if description != "":
            self.cyclonedx_package.set_copyrighttext(description)
        for hashes in component.findall(self.schema + "hashes"):
            for hash in hashes.findall(self.schema + "hash"):
                self.cyclonedx_package.set_checksum(str(hash.attrib["alg"]), hash.text)
        license_entries = []
        license_ids = []
        for licenses in component.findall(self.schema + "licenses"):
            expression_element = licenses.find(self.schema + "expression")
            expression = self._xml_component(licenses, "expression")
            if expression != "":
                expression_info = {"expression": expression}
                acknowledgement = expression_element.get("acknowledgement")
                if acknowledgement is not None:
                    expression_info["acknowledgement"] = acknowledgement
                bom_ref = expression_element.get("bom-ref")
                if bom_ref is not None:
                    expression_info["bom-ref"] = bom_ref
                license_entries.append(expression_info)
                license_ids.append(expression)
            for license in licenses.findall(self.schema + "license"):
                license_info = self._xml_license_entry(license)
                license_id = license_info.get("id", license_info.get("name"))
                if license_id is not None:
                    license_entries.append(license_info)
                    license_ids.append(license_id)
        if len(license_entries) > 1:
            license_expression = self.license_scanner.license_conjunction(license_ids)
            acknowledgements = {
                license_entry.get("acknowledgement")
                for license_entry in license_entries
            }
            if license_expression is not None and len(acknowledgements) == 1:
                self.cyclonedx_package.set_license_expression(
                    license_expression, acknowledgements.pop()
                )
            else:
                self.cyclonedx_package.set_licenselist(license_entries)
        elif len(license_entries) == 1:
            license_entry = license_entries[0]
            acknowledgement = license_entry.get("acknowledgement")
            if "expression" in license_entry:
                self.cyclonedx_package.set_license_expression(
                    license_entry["expression"], acknowledgement
                )
            else:
                license_id = license_entry.get("id", license_entry.get("name"))
                if acknowledgement == "concluded":
                    self.cyclonedx_package.set_licenseconcluded(license_id)
                elif acknowledgement == "declared":
                    self.cyclonedx_package.set_licensedeclared(license_id)
                else:
                    # Assume License concluded is same as license declared
                    self.cyclonedx_package.set_licenseconcluded(license_id)
                    self.cyclonedx_package.set_licensedeclared(license_id)
        copyright = self._xml_component(component, "copyright")
        if copyright != "":
            self.cyclonedx_package.set_copyrighttext(copyright)
        cpe = self._xml_component(component, "cpe")
        if cpe != "":
            if cpe.lower().startswith("cpe:2.3"):
                self.cyclonedx_package.set_cpe(cpe)
            elif cpe.lower().startswith("cpe:/"):
                self.cyclonedx_package.set_cpe(cpe, cpetype="cpe22Type")
        purl = self._xml_component(component, "purl")
        if purl != "":
            # Validate purl
            purl_validator = SBOMIdentifier(purl)
            if purl_validator.validate():
                self.cyclonedx_package.set_purl(purl)
            else:
                self.cyclonedx_package.set_purl(purl_validator.fix())
                # Add comment
                self.cyclonedx_package.set_property(
                    "PURL Comments", f"{purl} is not a valid PURL"
                )
        # Potentially multiple entries
        for properties in component.findall(self.schema + "properties"):
            for property in properties.findall(self.schema + "property"):
                params = property.attrib
                # Handle different ways of specifying property
                if params.get("value") is not None:
                    # Explicit value specified as attribute
                    value = params.get("value")
                else:
                    # Implicit value
                    value = property.text
                if params["name"] == "release_date":
                    self.cyclonedx_package.set_value("release_date", value)
                elif params["name"] == "build_date":
                    self.cyclonedx_package.set_value("build_date", value)
                elif params["name"] == "valid_until_date":
                    self.cyclonedx_package.set_value("valid_until_date", value)
                else:
                    self.cyclonedx_package.set_property(params["name"], value)
        for references in component.findall(self.schema + "externalReferences"):
            for reference in references.findall(self.schema + "reference"):
                params = reference.attrib
                ref_type = params.get("type")
                ref_url = self._xml_component(reference, "url")
                # Try to map type to package element
                if ref_type == "website":
                    self.cyclonedx_package.set_homepage(ref_url)
                elif ref_type == "distribution":
                    self.cyclonedx_package.set_downloadlocation(ref_url)

        # Save package metadata
        self.packages[(package, version)] = self.cyclonedx_package.get_package()
        self.id[bom_ref] = package
        # Handle component assembly
        for components in component.findall(self.schema + "components"):
            for component_assembly in components.findall(self.schema + "component"):
                self._parse_component_xml(component_assembly)

    def parse_components_xml(self):
        for components in self.root.findall(self.schema + "components"):
            for component in components.findall(self.schema + "component"):
                self._parse_component_xml(component)

    def parse_dependencies_xml(self, root_ref=None):
        relationships = []
        cyclonedx_relationship = SBOMRelationship()
        for dependency in self.root.findall(self.schema + "dependencies"):
            for depends in dependency.findall(self.schema + "dependency"):
                source = depends.attrib["ref"]
                if source not in self.id:
                    continue
                source_id = self.id[source]
                relationship_type = "DESCRIBES" if source == root_ref else "DEPENDS_ON"
                for depend in depends.findall(self.schema + "dependency"):
                    # CycloneDX dependencies may reference services as well as
                    # components. Services are not currently represented in
                    # self.id, so omit those relationships rather than failing
                    # the complete SBOM parse.
                    if depend.attrib["ref"] not in self.id:
                        continue
                    target_id = self.id[depend.attrib["ref"]]
                    cyclonedx_relationship.initialise()
                    cyclonedx_relationship.set_relationship(
                        source_id, relationship_type, target_id
                    )
                    cyclonedx_relationship.set_relationship_id(
                        source, depend.attrib["ref"]
                    )
                    relationships.append(cyclonedx_relationship.get_relationship())
        return relationships

    def parse_vulnerabilities_xml(self):
        # TODO
        vulnerabilities = []
        return vulnerabilities

    def parse_services_xml(self):
        # TODO
        services = []
        return services

    def parse_cyclonedx_xml(self, xml_root):
        self.root = xml_root
        # Extract schema
        self.schema = self.root.tag[: self.root.tag.find("}") + 1]
        document = self.parse_document_xml()
        self.parse_components_xml()
        dependencies = self.parse_dependencies_xml(document.get_value("bom-ref"))
        vulnerabilities = self.parse_vulnerabilities_xml()
        services = self.parse_services_xml()
        self.parsed["document"] = document
        # self.parsed["files"] = {}}
        self.parsed["packages"] = self.packages
        self.parsed["relationships"] = dependencies
        self.parsed["vulnerabilities"] = vulnerabilities
        self.parsed["services"] = services
        self.parsed["licences"] = self.licences
        return self.parsed
