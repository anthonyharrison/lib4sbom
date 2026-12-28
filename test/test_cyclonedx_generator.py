import json

import pytest

from lib4sbom.cyclonedx.cyclonedx_generator import CycloneDXGenerator as test_module
from lib4sbom.cyclonedx.cyclonedx_parser import CycloneDXParser
from lib4sbom.data.vulnerability import Vulnerability


class TestCycloneDXGenerator:
    def test_store(self):
        assert False

    def test_getBOM(self):
        assert False

    def test_generateTime(self):
        assert False

    def test_generateDocumentHeader(self):
        assert False

    def test_generateJSONDocumentHeader(self):
        assert False

    def test_generateXMLDocumentHeader(self):
        assert False

    def test_generateRelationship(self):
        assert False

    def test_generateComponent(self):
        assert False

    def test_generateJSONComponent(self):
        assert False

    def test_generateXMLComponent(self):
        assert False

    def test_generate_vulnerability_data_affects(self):
        # Version parsed from an affects entry is preserved in generated
        # vulnerabilities
        generator = test_module()
        component_data = {
            "type": "application",
            "supplier": None,
            "version": None,
            "bom-ref": None,
            "timestamp": "2026-01-01T00:00:00Z",
            "creator": None,
            "lifecycle": None,
            "distribution": None,
        }
        generator.generateDocumentHeader("testapp", component_data)
        vulnerability = {
            "id": "CVE-2026-0001",
            "status": "exploitable",
            "affects": [
                {"ref": "component-a", "version": "1.0"},
                {"ref": "component-b", "version": None},
            ],
        }
        generator.generate_vulnerability_data([vulnerability])
        vulnerabilities = generator.getBOM()["vulnerabilities"]
        assert len(vulnerabilities) == 1
        affects = vulnerabilities[0]["affects"]
        assert len(affects) == 2
        assert affects[0]["ref"] == "component-a"
        assert affects[0]["versions"] == [{"version": "1.0", "status": "affected"}]
        assert affects[1]["ref"] == "component-b"
        assert affects[1]["versions"] == [{"version": None, "status": "affected"}]

    def _generate_versions(self, vulnerability):
        # Return the versions of each affects entry of a generated vulnerability
        generator = test_module()
        component_data = {
            "type": "application",
            "supplier": None,
            "version": None,
            "bom-ref": None,
            "timestamp": "2026-01-01T00:00:00Z",
            "creator": None,
            "lifecycle": None,
            "distribution": None,
        }
        generator.generateDocumentHeader("testapp", component_data)
        generator.generate_vulnerability_data([vulnerability])
        affects = generator.getBOM()["vulnerabilities"][0]["affects"]
        return [entry.get("versions") for entry in affects]

    def test_generate_vulnerability_data_affects_range_and_status(self):
        # A parsed version range and the status of each version are preserved
        # (issue #125)
        sbom_string = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "vulnerabilities": [
                    {
                        "id": "CVE-2026-0001",
                        "analysis": {"state": "exploitable"},
                        "affects": [
                            {
                                "ref": "component-a",
                                "versions": [
                                    {"range": "vers:pypi/<1.0.1", "status": "affected"},
                                    {"version": "1.0.1", "status": "unaffected"},
                                    {"version": "1.0.2", "status": "unknown"},
                                ],
                            },
                        ],
                    }
                ],
            }
        )
        vulnerability = CycloneDXParser().parse(sbom_string)["vulnerabilities"][0]
        assert self._generate_versions(vulnerability) == [
            [{"range": "vers:pypi/<1.0.1", "status": "affected"}],
            [{"version": "1.0.1", "status": "unaffected"}],
            [{"version": "1.0.2", "status": "unknown"}],
        ]

    @pytest.mark.parametrize(
        "state, expected",
        [
            ("exploitable", [{"range": "vers:pypi/<2", "status": "affected"}]),
            ("not_affected", [{"range": "vers:pypi/<2", "status": "unaffected"}]),
            ("in_triage", None),
        ],
    )
    def test_generate_vulnerability_data_affects_range_without_status(
        self, state, expected
    ):
        # Without its own status, a range follows the state of the analysis. The
        # PURL of the vulnerability does not need a version.
        vulnerability = Vulnerability(validation="cyclonedx")
        vulnerability.set_id("CVE-2026-0001")
        vulnerability.set_status(state)
        vulnerability.set_value("purl", "pkg:pypi/example")
        vulnerability.set_affects("component-a", version_range="vers:pypi/<2")
        assert self._generate_versions(vulnerability.get_vulnerability()) == [expected]

    def test_generate_vulnerability_data_affects_status_in_triage(self):
        # The status of a version is kept when the analysis is not finished
        vulnerability = Vulnerability(validation="cyclonedx")
        vulnerability.set_id("CVE-2026-0001")
        vulnerability.set_status("in_triage")
        vulnerability.set_affects("component-a", "1.0", status="affected")
        assert self._generate_versions(vulnerability.get_vulnerability()) == [
            [{"version": "1.0", "status": "affected"}]
        ]

    def test_generate_component_property_values_are_strings(self):
        # CycloneDX requires property values to be strings
        generator = test_module()
        component_data = {
            "type": "application",
            "supplier": None,
            "version": None,
            "bom-ref": None,
            "timestamp": "2026-01-01T00:00:00Z",
            "creator": None,
            "lifecycle": None,
            "distribution": None,
        }
        generator.generateDocumentHeader("testapp", component_data)
        package = {
            "name": "example.dll",
            "version": "1.0",
            "type": "library",
            "property": [["filesize", 26088], ["cpu", "x64"]],
        }
        generator.generateComponent("1-example.dll", "library", package)
        properties = generator.getBOM()["components"][0]["properties"]
        assert properties == [
            {"name": "filesize", "value": "26088"},
            {"name": "cpu", "value": "x64"},
        ]

    @pytest.mark.parametrize(
        "serial_number",
        [
            "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
            "urn:uuid:00000000-0000-0000-0000-000000000000",
        ],
    )
    def test_generate_document_header_preserves_valid_serial_number(
        self, serial_number
    ):
        component_data = {
            "type": "application",
            "supplier": None,
            "version": None,
            "bom-ref": None,
            "timestamp": "2026-01-01T00:00:00Z",
            "creator": None,
            "lifecycle": None,
            "distribution": None,
        }
        json_gen = test_module(cyclonedx_format="json")
        json_gen.generateDocumentHeader("testapp", component_data, uuid=serial_number)
        assert json_gen.getBOM()["serialNumber"] == serial_number

        xml_gen = test_module(cyclonedx_format="xml")
        xml_gen.generateDocumentHeader("testapp", component_data, uuid=serial_number)
        assert f'serialNumber="{serial_number}"' in xml_gen.getBOM()

    @pytest.mark.parametrize(
        "invalid_serial",
        [
            None,
            "",
            "not-a-urn",
            "urn:uuid:",
            "urn:uuid:not-a-valid-uuid",
            "urn:uuid:3E671687-395B-41F5-A30F-A58921A69B79",
            "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79-extra",
            "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79\n",
        ],
    )
    def test_generate_document_header_replaces_invalid_serial_number(
        self, invalid_serial
    ):
        component_data = {
            "type": "application",
            "supplier": None,
            "version": None,
            "bom-ref": None,
            "timestamp": "2026-01-01T00:00:00Z",
            "creator": None,
            "lifecycle": None,
            "distribution": None,
        }
        json_gen = test_module(cyclonedx_format="json")
        json_gen.generateDocumentHeader("testapp", component_data, uuid=invalid_serial)
        generated_json = json_gen.getBOM()["serialNumber"]
        assert generated_json != invalid_serial
        assert test_module.SERIAL_NUMBER_PATTERN.fullmatch(generated_json)

        xml_gen = test_module(cyclonedx_format="xml")
        xml_gen.generateDocumentHeader("testapp", component_data, uuid=invalid_serial)
        serial_lines = [
            line for line in xml_gen.getBOM() if line.startswith('serialNumber="')
        ]
        assert len(serial_lines) == 1
        generated_xml = serial_lines[0].removeprefix('serialNumber="').removesuffix('"')
        assert generated_xml != invalid_serial
        assert test_module.SERIAL_NUMBER_PATTERN.fullmatch(generated_xml)
