from lib4sbom.cyclonedx.cyclonedx_generator import CycloneDXGenerator as test_module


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

    def test_generate_json_license_expression(self):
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
            "name": "example",
            "version": "1.0",
            "type": "library",
            "licenseconcluded": "MIT AND Apache-2.0",
        }
        generator.generateComponent("1-example", "library", package)
        licenses = generator.getBOM()["components"][0]["licenses"]
        assert licenses[0]["expression"] == "MIT AND Apache-2.0"
        assert "license" not in licenses[0]

    def test_generate_json_license_exception_expression(self):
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
            "name": "example",
            "version": "1.0",
            "type": "library",
            "licenseconcluded": "Apache-2.0 WITH LLVM-exception",
        }
        generator.generateComponent("1-example", "library", package)
        licenses = generator.getBOM()["components"][0]["licenses"]
        assert licenses[0]["expression"] == "Apache-2.0 WITH LLVM-exception"
        assert "license" not in licenses[0]

    def test_generate_json_or_later_license_expression(self):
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
            "name": "example",
            "version": "1.0",
            "type": "library",
            "licenseconcluded": "Apache-1.0+",
        }
        generator.generateComponent("1-example", "library", package)
        licenses = generator.getBOM()["components"][0]["licenses"]
        assert licenses[0]["expression"] == "Apache-1.0+"
        assert "license" not in licenses[0]

    def test_generate_xml_license_expression(self):
        generator = test_module(cyclonedx_format="xml")
        generator.generateXMLDocumentHeader("testapp")
        package = {
            "name": "example",
            "version": "1.0",
            "type": "library",
            "licenseconcluded": "MIT AND Apache-2.0",
        }
        generator.generateComponent("1-example", "library", package)
        xml = "\n".join(generator.getBOM())
        assert '<expression acknowledgement="concluded">MIT AND Apache-2.0</expression>' in xml
        assert '<id>"MIT AND Apache-2.0"</id>' not in xml

    def test_generate_json_license_list_entries_are_license_objects(self):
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
        license_entries = [
            {"id": "MIT", "acknowledgement": "concluded"},
            {"id": "Apache-2.0", "acknowledgement": "declared"},
        ]
        package = {
            "name": "example",
            "version": "1.0",
            "type": "library",
            "licenselist": license_entries,
        }
        generator.generateComponent("1-example", "library", package)
        licenses = generator.getBOM()["components"][0]["licenses"]
        assert licenses == [{"license": entry} for entry in license_entries]

    def test_generate_xml_license_list_preserves_acknowledgements(self):
        generator = test_module(cyclonedx_format="xml")
        generator.generateXMLDocumentHeader("testapp")
        package = {
            "name": "example",
            "version": "1.0",
            "type": "library",
            "licenselist": [
                {"id": "MIT", "acknowledgement": "concluded"},
                {"id": "Apache-2.0", "acknowledgement": "declared"},
            ],
        }
        generator.generateComponent("1-example", "library", package)
        xml = "\n".join(generator.getBOM())
        assert '<license acknowledgement="concluded">' in xml
        assert "<id>MIT</id>" in xml
        assert '<license acknowledgement="declared">' in xml
        assert "<id>Apache-2.0</id>" in xml
        assert '<id>"MIT"</id>' not in xml

    def test_generate_xml_declared_license(self):
        generator = test_module(cyclonedx_format="xml")
        generator.generateXMLDocumentHeader("testapp")
        package = {
            "name": "example",
            "version": "1.0",
            "type": "library",
            "licensedeclared": "MIT",
        }
        generator.generateComponent("1-example", "library", package)
        xml = "\n".join(generator.getBOM())
        assert '<license acknowledgement="declared">' in xml
        assert "<id>MIT</id>" in xml

    def test_generate_json_license_list_omits_unsupported_version_metadata(self):
        license_entries = [
            {"id": "MIT", "acknowledgement": "concluded", "bom-ref": "license-mit"}
        ]
        package = {
            "name": "example",
            "version": "1.0",
            "type": "library",
            "licenselist": license_entries,
        }

        generator = test_module()
        generator.spec_version("1.4")
        generator.generateComponent("1-example", "library", package)
        license = generator.getBOM()["components"][0]["licenses"][0]["license"]
        assert license == {"id": "MIT"}

        generator = test_module()
        generator.spec_version("1.5")
        generator.generateComponent("1-example", "library", package)
        license = generator.getBOM()["components"][0]["licenses"][0]["license"]
        assert license == {"id": "MIT", "bom-ref": "license-mit"}

    def test_generate_xml_license_list_omits_unsupported_version_metadata(self):
        package = {
            "name": "example",
            "version": "1.0",
            "type": "library",
            "licenselist": [
                {"id": "MIT", "acknowledgement": "concluded", "bom-ref": "license-mit"}
            ],
        }

        generator = test_module(cyclonedx_format="xml")
        generator.spec_version("1.4")
        generator.generateComponent("1-example", "library", package)
        xml = "\n".join(generator.getBOM())
        assert "<license>" in xml
        assert "acknowledgement=" not in xml
        assert "bom-ref=\"license-mit\"" not in xml

        generator = test_module(cyclonedx_format="xml")
        generator.spec_version("1.5")
        generator.generateComponent("1-example", "library", package)
        xml = "\n".join(generator.getBOM())
        assert '<license bom-ref="license-mit">' in xml
        assert "acknowledgement=" not in xml
