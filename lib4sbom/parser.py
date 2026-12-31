# Copyright (C) 2023 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import os
from pathlib import Path
from typing import Dict, List

import yaml

from lib4sbom.cyclonedx.cyclonedx_parser import CycloneDXParser
from lib4sbom.exception import SBOMParserException
from lib4sbom.sbom import SBOM, ParserType, SBOMData
from lib4sbom.spdx.spdx_parser import SPDXParser


class SBOMParser:
    """
    Simple SBOM Parser.

    Parameters
    ----------
    sbom_type : string
        The type of SBOM (either spdx, cyclonedx or auto)

        auto is used to automatically work out the SBOM type

        Default is auto
    """

    def __init__(self, sbom_type: str = "auto"):
        self.debug = os.getenv("LIB4SBOM_DEBUG") is not None
        self.sbom_type = sbom_type
        self.document = None
        self.files = None
        self.packages = None
        self.relationships = None
        self.vulnerabilities = None
        self.services = None
        self.licenses = None
        self.definitions = None
        self.signature = None
        self.sbom = SBOM(self.sbom_type)

    def parse_file(self, filename: str) -> None:
        """Parses a SBOM file

        In the absence of a recognised filename extension, the SBOM
        format and type are identified from the file's content

        Parameters
        ----------
        filename : string
            The filename of the SBOM
        """
        # Check file exists
        invalid_file = True
        if len(filename) > 0:
            # Check path
            filePath = Path(filename)
            # Check path exists, a valid file and not empty file
            if filePath.exists() and filePath.is_file() and filePath.stat().st_size > 0:
                # Assume that processing can proceed
                invalid_file = False

        if invalid_file:
            raise FileNotFoundError

        # Determine parser type
        if filename.endswith((".bom.json", ".cdx.json")):
            parser_type = ParserType.CYCLONEDX_JSON
        elif filename.endswith((".bom.xml", ".cdx.xml", ".xml")):
            parser_type = ParserType.CYCLONEDX_XML

        elif filename.endswith(".spdx"):
            parser_type = ParserType.SPDX_TAG
        elif filename.endswith(".jsonld"):
            # SPDX3
            parser_type = ParserType.SPDX_JSONLD
        elif filename.endswith(".spdx.json"):
            parser_type = ParserType.SPDX_JSON
        elif filename.endswith((".spdx.yaml", "spdx.yml")):
            parser_type = ParserType.SPDX_YML
        elif filename.endswith(".spdx.rdf"):
            parser_type = ParserType.SPDX_RDF
        elif filename.endswith(".spdx.xml"):
            parser_type = ParserType.SPDX_XML
        elif filename.endswith(".json"):
            # Convention for SPDX is to use .spdx.json extension but
            # check any json file just in case. Attempts to parse a CycloneDX JSON
            # file will result in no data being returned.
            parser_type = ParserType.JSON
        else:
            # Filename extension is not recognised, so identify the SBOM
            # format and type from the file contents
            sbom_string = self._read_text(filename)
            self._parse_sbom(sbom_string)
            if (
                len(self.get_document()) == 0
                and len(self.get_files()) == 0
                and len(self.get_packages()) == 0
                and len(self.get_relationships()) == 0
                and len(self.get_vulnerabilities()) == 0
                and len(self.get_services()) == 0
                and len(self.get_licenses()) == 0
                and len(self.get_definitions()) == 0
            ):
                # No SBOM data identified from the file contents
                if self.debug:
                    print(f"No SBOM data identified in file {filename}")
                raise SBOMParserException(f"No SBOM data identified in file {filename}")
            return

        with open(filename, "r", encoding="utf-8") as f:
            sbom_string = f.read()
        self._parse_sbom(sbom_string, parser_type)

    def _read_text(self, filename: str) -> str:
        """Reads a file which may not be a text file

        Binary files (e.g. images, videos or archives) are identified from
        the start of the file, so that large files are not read completely

        Parameters
        ----------
        filename : string
            The filename

        Returns
        -------
        content : string
        """
        with open(filename, "rb") as f:
            binary_file = b"\0" in f.read(8192)
        if not binary_file:
            try:
                return Path(filename).read_text(encoding="utf-8")
            except UnicodeDecodeError:
                pass
        if self.debug:
            print(f"{filename} is not a text file")
        raise SBOMParserException(f"No SBOM data identified in file {filename}")

    def parse_string(self, sbom_string: str) -> None:
        """Parses a SBOM string

        Parameters
        ----------
        sbom_string : string
            SBOM content
        """
        canonical_string = sbom_string.strip()
        self._parse_sbom(canonical_string, None)

    def _parse_sbom(self, sbom_string: str, parser_type: ParserType = None) -> None:
        """Parses a SBOM file or string

        Parameters
        ----------
        sbom_string : string
            SBOM content
        parser_type : ParserType
            Parser type
        """
        # Set up parser
        if self.sbom_type == "cyclonedx":
            self.parser = CycloneDXParser()
        else:
            # Default parser is SPDX
            self.parser = SPDXParser()

        try:
            if self.sbom_type == "auto":
                # Work out the SBOM type for file
                # Assume SPDX...
                self.sbom_type = "spdx"
                # (
                #     self.document,
                #     self.files,
                #     self.packages,
                #     self.relationships,
                #     self.vulnerabilities,
                #     self.services,
                #     self.licenses,
                # ) = self.parser.parse(sbom_string, parser_type)
                parsed = self.parser.parse(sbom_string, parser_type)
                self.document = parsed["document"]
                self.files = parsed["files"]
                self.packages = parsed["packages"]
                self.relationships = parsed["relationships"]
                self.vulnerabilities = parsed["vulnerabilities"]
                self.services = parsed["services"]
                self.licenses = parsed["licences"]
                self.definitions = parsed["definitions"]
                self.signature = parsed["signature"]
                # but if no packages or files found, assume it must be CycloneDX
                if (
                    len(self.packages) == 0
                    and len(self.files) == 0
                    and len(self.vulnerabilities) == 0
                ):
                    self.sbom_type = "cyclonedx"
                    self.parser = CycloneDXParser()
                    # (
                    #     self.document,
                    #     self.files,
                    #     self.packages,
                    #     self.relationships,
                    #     self.vulnerabilities,
                    #     self.services,
                    #     self.licenses,
                    # ) = self.parser.parse(sbom_string, parser_type)
                    parsed = self.parser.parse(sbom_string, parser_type)
                    self.document = parsed["document"]
                    self.files = parsed["files"]
                    self.packages = parsed["packages"]
                    self.relationships = parsed["relationships"]
                    self.vulnerabilities = parsed["vulnerabilities"]
                    self.services = parsed["services"]
                    self.licenses = parsed["licences"]
                    self.definitions = parsed["definitions"]
                    self.signature = parsed["signature"]
            else:
                # (
                #     self.document,
                #     self.files,
                #     self.packages,
                #     self.relationships,
                #     self.vulnerabilities,
                #     self.services,
                #     self.licenses,
                # ) = self.parser.parse(sbom_string, parser_type)
                parsed = self.parser.parse(sbom_string, parser_type)
                self.document = parsed["document"]
                self.files = parsed["files"]
                self.packages = parsed["packages"]
                self.relationships = parsed["relationships"]
                self.vulnerabilities = parsed["vulnerabilities"]
                self.services = parsed["services"]
                self.licenses = parsed["licences"]
                self.definitions = parsed["definitions"]
                self.signature = parsed["signature"]
            self.sbom.add_files(self.files)
            self.sbom.add_packages(self.packages)
            self.sbom.add_relationships(self.relationships)
            if len(self.document) > 0:
                self.sbom.add_document(self.document.get_document())
            if len(self.vulnerabilities) > 0:
                self.sbom.add_vulnerabilities(self.vulnerabilities)
            if len(self.services) > 0:
                self.sbom.add_services(self.services)
            if len(self.licenses) > 0:
                self.sbom.add_licenses(self.licenses)
            if len(self.definitions) > 0:
                self.sbom.add_definitions(self.definitions)
            if len(self.signature) > 0:
                self.sbom.add_signature(self.signature)
            self.sbom.set_type(self.sbom_type)
            if parser_type is None:
                # SBOM format not identified from the filename,
                # so detect it from the SBOM contents using the
                # SBOM type determined by the parse
                self.sbom.set_format(self._detect_format(sbom_string, self.sbom_type))
            else:
                self.sbom.set_format(self.set_format(parser_type))
        except KeyError:
            if self.debug:
                print("Key Error")
            raise SBOMParserException("Key Error in processing SBOM")
        except TypeError:
            if self.debug:
                print("Type Error")
            raise SBOMParserException("Type Error in processing SBOM")

    def set_type(self, sbom_type: str = "auto") -> None:
        self.sbom_type = sbom_type

    def _detect_format(self, sbom_string: str, sbom_type: str) -> str:
        """Identify the SBOM format from the SBOM contents

        Parameters
        ----------
        sbom_string : string
            SBOM content
        sbom_type : string
            The type of SBOM (spdx or cyclonedx)

        Returns
        -------
        SBOMformat : string
        """
        if sbom_type == "cyclonedx":
            # CycloneDX is only available in JSON and XML formats
            if sbom_string.startswith("{"):
                return "json"
            if sbom_string.startswith("<"):
                return "xml"
            return "unknown"
        # SPDX formats
        if sbom_string.startswith("{"):
            if '"@context"' in sbom_string or '"@graph"' in sbom_string:
                # SPDX 3.x files are JSON-LD serialisations containing
                # an @context and/or an @graph element
                return "jsonld"
            return "json"
        if sbom_string.startswith("<"):
            if "<spdx:packages>" in sbom_string:
                # SPDX RDF/XML serialisation
                return "rdf"
            return "xml"
        # SPDX YAML and tag-value files have very similar content, so
        # YAML files are identified by parsing the content as a YAML
        # mapping with SPDX data (mirrors the detection performed by
        # the SPDX parser)
        try:
            yml_data = yaml.safe_load(sbom_string)
        except yaml.YAMLError:
            yml_data = None
        if isinstance(yml_data, dict) and "SPDXID" in yml_data:
            return "yml"
        if "PackageName:" in sbom_string:
            # SPDX tag-value files contain package data on
            # 'PackageName' lines
            return "tag"
        return "unknown"

    def set_format(self, parser_type: ParserType) -> str:
        if (
            parser_type == ParserType.CYCLONEDX_JSON
            or parser_type == ParserType.SPDX_JSON
            or parser_type == ParserType.JSON
        ):
            return "json"
        elif (
            parser_type == ParserType.CYCLONEDX_XML
            or parser_type == ParserType.SPDX_XML
        ):
            return "xml"
        elif parser_type == ParserType.SPDX_TAG:
            return "tag"
        elif parser_type == ParserType.SPDX_JSONLD:
            return "jsonld"
        elif parser_type == ParserType.SPDX_YML:
            return "yml"
        elif parser_type == ParserType.SPDX_RDF:
            return "rdf"
        return "unknown"

    def get_sbom(self) -> SBOMData:
        """Return the constituent components of SBOM
        Returns
        -------
        SBOM : SBOMData object
        """
        return self.sbom.get_sbom()

    def get_type(self) -> str:
        """Return the type of SBOM
        Returns
        -------
        SBOMtype : string
        """
        return self.sbom.get_type()

    def get_format(self) -> str:
        """Return the format of SBOM
        Returns
        -------
        SBOMformat : string
        """
        return self.sbom.get_format()

    def get_files(self) -> List[Dict]:
        """Returns the file elements from within a parsed SBOM
        Returns
        -------
        files : list of SBOMfile objects

        """
        return self.sbom.get_files()

    def get_packages(self) -> List[Dict]:
        """Returns the package elements from within a parsed SBOM
        Returns
        -------
        packages : list of SBOMPackage objects

        """
        return self.sbom.get_packages()

    def get_relationships(self) -> List[List[str]]:
        """Returns the relationship elements from within a parsed SBOM
        Returns
        -------
        relationships : list of SBOMRelationship objects

        """
        return self.sbom.get_relationships()

    def get_document(self) -> Dict:
        """Returns the relationship elements from within a parsed SBOM
        Returns
        -------
        relationships : list of SBOMDocument objects

        """
        return self.sbom.get_document()

    def get_vulnerabilities(self) -> List[Dict]:
        """Returns the vulnerability elements from within a parsed SBOM
        Returns
        -------
        relationships : list of SBOMVulnerability objects

        """
        return self.sbom.get_vulnerabilities()

    def get_services(self) -> List[Dict]:
        """Returns the service elements from within a parsed SBOM
        Returns
        -------
        services : list of SBOMService objects

        """
        return self.sbom.get_services()

    def get_licenses(self) -> List[Dict]:
        """Returns the license elements from within a parsed SBOM
        Returns
        -------
        licenses : list of SBOMLicense objects

        """
        return self.sbom.get_licenses()

    def get_definitions(self) -> List[Dict]:
        """Returns the definition elements from within a parsed SBOM
        Returns
        -------
        definitions : list of SBOMDefintion objects

        """
        return self.sbom.get_definitions()

    def get_signature(self) -> Dict:
        """Returns the signature element from within a parsed SBOM
        Returns
        -------
        signature : JSF signature object

        """
        return self.sbom.get_signature()
