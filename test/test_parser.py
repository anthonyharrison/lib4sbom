import json
import os
import tempfile
from unittest.mock import patch

import pytest

from lib4sbom.exception import SBOMParserException
from lib4sbom.parser import SBOMParser


class TestParser:
    def test_parse_file(self):
        files = []
        for dirpath, _, filenames in os.walk("../samples"):
            files.extend([os.path.join(dirpath, x) for x in filenames])
        for dirpath, _, filenames in os.walk("./data"):
            files.extend([os.path.join(dirpath, x) for x in filenames])
            break
        for f in files:
            print(f)
            a = SBOMParser()
            a.parse_file(f)
            assert a.get_packages()

    def test_parse_file_no_filename_extension(self):
        # SBOM files without a recognised filename extension are
        # identified from the file contents
        test_dir = os.path.dirname(os.path.abspath(__file__))
        formats = [
            (os.path.join(test_dir, "data", "testapp.spdx.json"), "spdx", "json"),
            (
                os.path.join(
                    test_dir, "data", "CDX", "software_component_use_case.cdx.json"
                ),
                "cyclonedx",
                "json",
            ),
            (os.path.join(test_dir, "data", "cyclonedx_test.xml"), "cyclonedx", "xml"),
            (os.path.join(test_dir, "data", "spdx_test.spdx"), "spdx", "tag"),
            (os.path.join(test_dir, "data", "testapp2.spdx.yaml"), "spdx", "yml"),
            (
                os.path.join(test_dir, "..", "samples", "spdx.spdx.rdf"),
                "spdx",
                "rdf",
            ),
        ]
        for file_name, sbom_type, sbom_format in formats:
            with open(file_name, "r", encoding="utf-8") as sbom_file:
                sbom_string = sbom_file.read()
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", suffix="", delete=False
            ) as test_file:
                test_file.write(sbom_string)
                test_filename = test_file.name
            try:
                sbom_parser = SBOMParser()
                sbom_parser.parse_file(test_filename)
                assert sbom_parser.get_type() == sbom_type
                assert sbom_parser.get_format() == sbom_format
                assert sbom_parser.get_packages()
            finally:
                os.unlink(test_filename)

    def test_parse_file_invalid_content_no_filename_extension(self):
        # Content which is not an SBOM is reported with SBOMParserException
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix="", delete=False
        ) as test_file:
            test_file.write("This is not a SBOM file")
            test_filename = test_file.name
        try:
            sbom_parser = SBOMParser()
            with pytest.raises(SBOMParserException):
                sbom_parser.parse_file(test_filename)
        finally:
            os.unlink(test_filename)

    @pytest.mark.parametrize(
        "content",
        (
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
            # Text which is not UTF-8
            "caf\u00e9".encode("latin-1"),
        ),
    )
    def test_parse_file_not_text_no_filename_extension(self, tmp_path, content):
        test_file = tmp_path / "test_file"
        test_file.write_bytes(content)
        with pytest.raises(SBOMParserException):
            SBOMParser().parse_file(str(test_file))

    @pytest.mark.parametrize(
        "content, sbom_type",
        (
            ("name: paint\nversion: 1.0\n", None),
            (
                '{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, '
                '"components": [{"type": "library", "name": "paint", '
                '"version": "1.0"}]}',
                "cyclonedx",
            ),
        ),
    )
    def test_parse_string_only_loads_spdx_as_yaml(self, content, sbom_type):
        # Loading YAML is slow, so it is not done for other content
        sbom_parser = SBOMParser()
        with patch("lib4sbom.spdx.spdx_parser.yaml.safe_load") as safe_load:
            sbom_parser.parse_string(content)
        safe_load.assert_not_called()
        if sbom_type is None:
            assert not sbom_parser.get_document()
        else:
            assert sbom_parser.get_type() == sbom_type
            assert sbom_parser.get_packages()

    def test_parse_file_jsonld_no_filename_extension(self):
        # SPDX 3.x JSON-LD content in a file without a recognised filename
        # extension is identified from the file contents
        jsonld_content = json.dumps(
            {
                "@context": "https://spdx.org/rdf-3.0/spdx-context.jsonld",
                "@graph": [
                    {
                        "type": "SpdxDocument",
                        "spdxId": "https://spdx.org/spdxdocs/spdx-test-document",
                        "name": "SPDX-Test-Document",
                    },
                    {
                        "type": "software_Package",
                        "spdxId": "https://spdx.org/spdxdocs/spdx-test-package-1",
                        "name": "test-package-1",
                    },
                ],
            }
        )
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix="", delete=False
        ) as test_file:
            test_file.write(jsonld_content)
            test_filename = test_file.name
        try:
            sbom_parser = SBOMParser()
            sbom_parser.parse_file(test_filename)
            assert sbom_parser.get_type() == "spdx"
            assert sbom_parser.get_format() == "jsonld"
            assert sbom_parser.get_packages()
        finally:
            os.unlink(test_filename)

    def test_parse_string(self):
        files = []
        for dirpath, _, filenames in os.walk("../samples"):
            files.extend([os.path.join(dirpath, x) for x in filenames])
        for dirpath, _, filenames in os.walk("./data"):
            files.extend([os.path.join(dirpath, x) for x in filenames])
            break
        for f in files:
            print(f)
            a = SBOMParser()
            with open(f, "r", encoding="utf-8") as f:
                sbom_string = f.read()
                a.parse_string(sbom_string)
            assert a.get_packages()

    def test_parse_cyclonedx_xml_dependency_on_service(self):
        xml_sbom = """<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <components>
    <component type="library" bom-ref="pkg:pypi/requests@2.32.3">
      <name>requests</name>
      <version>2.32.3</version>
      <purl>pkg:pypi/requests@2.32.3</purl>
    </component>
  </components>
  <services>
    <service bom-ref="svc-auth">
      <name>auth-service</name>
    </service>
  </services>
  <dependencies>
    <dependency ref="pkg:pypi/requests@2.32.3">
      <dependency ref="svc-auth"/>
    </dependency>
  </dependencies>
</bom>
"""
        sbom_parser = SBOMParser()
        sbom_parser.parse_string(xml_sbom)

        assert len(sbom_parser.get_packages()) == 1

    def test_parse_spdx_tag_package_name_with_colon(self):
        sbom_string = """SPDXVersion: SPDX-2.3
            DataLicense: CC0-1.0
            SPDXID: SPDXRef-DOCUMENT
            DocumentName: demo-app
            DocumentNamespace: http://spdx.org/spdxdocs/demo-app-1234
            Creator: Tool: trivy-0.58.0
            Created: 2026-11-24T00:00:00Z
            
            PackageName: org.apache.logging.log4j:log4j-api
            SPDXID: SPDXRef-Package-log4j-api
            PackageVersion: 2.17.1
            PackageDownloadLocation: NOASSERTION
            FilesAnalyzed: false
            
            PackageName: org.apache.logging.log4j:log4j-core
            SPDXID: SPDXRef-Package-log4j-core
            PackageVersion: 2.17.1
            PackageDownloadLocation: NOASSERTION
            FilesAnalyzed: false
            
            Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-Package-log4j-core
            Relationship: SPDXRef-Package-log4j-core DEPENDS_ON SPDXRef-Package-log4j-api
            """
        sbom_parser = SBOMParser()
        sbom_parser.parse_string(sbom_string)
        assert sbom_parser.get_type() == "spdx"
        assert [p["name"] for p in sbom_parser.get_packages()] == [
            "org.apache.logging.log4j:log4j-api",
            "org.apache.logging.log4j:log4j-core",
        ]
        assert len(sbom_parser.get_relationships()) > 0
        assert [r["target"] for r in sbom_parser.get_relationships()] == [
            "org.apache.logging.log4j:log4j-core",
            "org.apache.logging.log4j:log4j-api",
        ]

    @pytest.mark.parametrize(
        "comment, lifecycle",
        [
            ("SBOM Type: Build - Software version 1.0.0", "build"),
            ("SBOM Type: Build\nSoftware version: 1.0.0", "build"),
            ("SBOM Type: Source, from the repository", "pre-build"),
            ("SBOM Type: runtime", "discovery"),
            ("SBOM Type: Other", None),
            ("SBOM Type: ", None),
        ],
    )
    def test_parse_spdx_sbom_type_comment(self, comment, lifecycle):
        json_sbom = json.dumps(
            {
                "SPDXID": "SPDXRef-DOCUMENT",
                "spdxVersion": "SPDX-2.3",
                "dataLicense": "CC0-1.0",
                "name": "test",
                "documentNamespace": "https://spdx.org/spdxdocs/test-1.0",
                "creationInfo": {
                    "created": "2026-01-01T00:00:00Z",
                    "creators": ["Tool: test-1.0"],
                    "comment": comment,
                },
                "packages": [
                    {
                        "SPDXID": "SPDXRef-Package-pyyaml",
                        "name": "pyyaml",
                        "versionInfo": "6.0.1",
                    }
                ],
            }
        )
        tag_sbom = f"""SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: test
DocumentNamespace: https://spdx.org/spdxdocs/test-1.0
Creator: Tool: test-1.0
Created: 2026-01-01T00:00:00Z
CreatorComment: <text>{comment}</text>

PackageName: pyyaml
SPDXID: SPDXRef-Package-pyyaml
PackageVersion: 6.0.1
"""
        for sbom_string in (json_sbom, tag_sbom):
            sbom_parser = SBOMParser()
            sbom_parser.parse_string(sbom_string)
            assert sbom_parser.get_type() == "spdx"
            assert [p["name"] for p in sbom_parser.get_packages()] == ["pyyaml"]
            assert sbom_parser.get_document().get("lifecycle") == lifecycle

    def test_get_files(self):
        assert True

