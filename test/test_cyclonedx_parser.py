import json
import pytest
import os

from lib4sbom.cyclonedx.cyclonedx_parser import CycloneDXParser as test_module
from lib4sbom.data.document import SBOMDocument


class TestCycloneDX_parser:
    def get_test_filepath(self, relpath):
        file_path = os.path.abspath(os.path.realpath(__file__))
        test_data_path = os.path.join(os.path.dirname(file_path), "data")
        return os.path.join(test_data_path, relpath)

    def _read_test_file(self, relpath):
        path = self.get_test_filepath(relpath)
        with open(path, "r", encoding="utf-8") as sbom_file:
            return sbom_file.read()

    def test_parse(self):
        assert True

    def test_parse_cyclonedx_json(self):
        test_parser = test_module()
        sbom_string = self._read_test_file("testapp2.json")
        result = test_parser.parse(sbom_string)
        assert len(result["packages"]) > 0
        for name, version, _ in result["packages"]:
            print (name,version)
            assert version is not None
            assert isinstance(version, str)

    @pytest.mark.parametrize(
        "version, tools, creators",
        [
            ("1.5", {"services": [{"name": "scanner"}]}, ["scanner"]),
            (
                "1.6",
                {"services": [{"name": "scanner", "version": "2"}]},
                ["scanner#2"],
            ),
            (
                "1.7",
                {
                    "components": [{"type": "application", "name": "builder"}],
                    "services": [{"name": "scanner", "version": "2"}],
                },
                ["builder", "scanner#2"],
            ),
            ("1.6", {}, []),
            ("1.5", [], []),
            ("1.4", [{"vendor": "example"}, {"name": "scanner"}], ["scanner"]),
            ("1.4", [{"name": "scanner", "version": "2"}], ["scanner#2"]),
            ("1.6", [{"name": "one"}, {"name": "two"}], ["one", "two"]),
            # Also retain support for the nested array form read by older releases.
            ("1.5", [{"components": [{"name": "builder"}]}], ["builder"]),
        ],
    )
    def test_json_metadata_tools(self, version, tools, creators):
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": version,
            "version": 1,
            "metadata": {
                "tools": tools,
                "authors": [{"name": "Alex"}],
                "component": {"type": "application", "name": "app", "bom-ref": "app"},
            },
            "components": [
                {"type": "library", "name": "lib", "version": "1", "bom-ref": "lib"}
            ],
            "dependencies": [{"ref": "app", "dependsOn": ["lib"]}],
        }
        result = test_module().parse(json.dumps(bom))
        assert list(result["packages"]) == [("lib", "1", "lib")]
        assert [(r["source_id"], r["target_id"]) for r in result["relationships"]] == [
            ("app", "lib")
        ]
        assert result["document"].get_creator() == [
            ["tool", name] for name in creators
        ] + [["person", "Alex#"]]

    def test_parse_cyclonedx_xml(self):
        test_parser = test_module()
        sbom_string = self._read_test_file("hadoop-aliyun-3.4.1-cyclonedx.xml")
        result = test_parser.parse(sbom_string)
        assert len(result["packages"]) > 0

    @pytest.mark.parametrize("root_first", [True, False])
    def test_json_dependency_order(self, root_first):
        dependencies = [
            {"ref": "app", "dependsOn": ["a", "b"]},
            {"ref": "a", "dependsOn": ["b"]},
            {"ref": "b", "dependsOn": []},
        ]
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "component": {"type": "application", "name": "demo", "bom-ref": "app"}
            },
            "components": [
                {"type": "library", "name": "alpha", "bom-ref": "a"},
                {"type": "library", "name": "beta", "bom-ref": "b"},
            ],
            "dependencies": dependencies if root_first else dependencies[::-1],
        }
        result = test_module().parse(json.dumps(bom))
        assert sorted(
            (r["source_id"], r["type"], r["target_id"]) for r in result["relationships"]
        ) == [
            ("a", "DEPENDS_ON", "b"),
            ("app", "DESCRIBES", "a"),
            ("app", "DESCRIBES", "b"),
        ]

    def test_json_dependency_without_metadata(self):
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [
                {"type": "library", "name": "alpha", "bom-ref": "a"},
                {"type": "library", "name": "beta", "bom-ref": "b"},
            ],
            "dependencies": [{"ref": "a", "dependsOn": ["b"]}, {"ref": "b"}],
        }
        result = test_module().parse(json.dumps(bom))
        assert [r["type"] for r in result["relationships"]] == ["DEPENDS_ON"]

    def test_xml_dependency_order(self):
        bom = """<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
          <metadata>
            <component type="application" bom-ref="app"><name>demo</name></component>
          </metadata>
          <components>
            <component type="library" bom-ref="a"><name>alpha</name></component>
            <component type="library" bom-ref="b"><name>beta</name></component>
          </components>
          <dependencies>
            <dependency ref="a"><dependency ref="b"/></dependency>
            <dependency ref="app"><dependency ref="a"/><dependency ref="b"/></dependency>
            <dependency ref="b"/>
          </dependencies>
        </bom>"""
        result = test_module().parse(bom)
        assert [
            (r["source_id"], r["type"], r["target_id"]) for r in result["relationships"]
        ] == [
            ("a", "DEPENDS_ON", "b"),
            ("app", "DESCRIBES", "a"),
            ("app", "DESCRIBES", "b"),
        ]

    @pytest.mark.parametrize("as_xml", [False, True])
    @pytest.mark.parametrize("with_ref", [False, True])
    def test_components_with_same_name_and_version(self, as_xml, with_ref):
        # As in the SBOM of OWASP Juice Shop: cookie and its types are two packages
        purls = ["pkg:npm/%40types/cookie@0.4.1", "pkg:npm/cookie@0.4.1"]
        if as_xml:
            components = "".join(
                '<component type="library"'
                + (f' bom-ref="{purl}"' if with_ref else "")
                + f"><name>cookie</name><version>0.4.1</version><purl>{purl}</purl>"
                "</component>"
                for purl in purls
            )
            sbom = (
                '<bom xmlns="http://cyclonedx.org/schema/bom/1.4" version="1">'
                f"<components>{components}</components></bom>"
            )
            result = test_module().parse(sbom)
        else:
            components = [
                {"type": "library", "name": "cookie", "version": "0.4.1", "purl": purl}
                for purl in purls
            ]
            if with_ref:
                for component in components:
                    component["bom-ref"] = component["purl"]
            sbom = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.4",
                "components": components,
            }
            result = test_module().parse(json.dumps(sbom))

        references = [
            package["externalreference"][0][2]
            for package in result["packages"].values()
        ]
        assert references == purls

    def test_parse_cyclonedx_multiple_licenses_json(self):
        test_parser = test_module()
        sbom_string = self._read_test_file("testapp2.json")
        result = test_parser.parse(sbom_string)
        multi_license = None
        for package in result["packages"].values():
            if package["name"] == "multi-license":
                multi_license = package
                break
        assert multi_license is not None, "Did not find expected package multi-license"
        assert "licenselist" not in multi_license
        assert multi_license["licenseconcluded"] == "MIT AND Apache-2.0"
        assert multi_license["licensedeclared"] == "MIT AND Apache-2.0"

    def test_parse_cyclonedx_multiple_licenses_xml(self):
        test_parser = test_module()
        sbom_string = """<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <components>
    <component type="library">
      <name>multi-license</name>
      <version>1.0</version>
      <licenses>
        <license><id>MIT</id></license>
        <license><id>Apache-2.0</id></license>
      </licenses>
    </component>
  </components>
</bom>"""
        result = test_parser.parse(sbom_string)
        package = next(iter(result["packages"].values()))
        assert package["licenseconcluded"] == "MIT AND Apache-2.0"
        assert package["licensedeclared"] == "MIT AND Apache-2.0"

    def test_parse_cyclonedx_xml_license_expression(self):
        test_parser = test_module()
        expression = "EPL-2.0 OR GPL-2.0 WITH Classpath-exception-2.0"
        sbom_string = f"""<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <components>
    <component type="library">
      <name>expression-license</name>
      <version>1.0</version>
      <licenses><expression>{expression}</expression></licenses>
    </component>
  </components>
</bom>"""
        result = test_parser.parse(sbom_string)
        package = next(iter(result["packages"].values()))
        assert package["licenseconcluded"] == expression
        assert package["licensedeclared"] == expression

    def test_parse_cyclonedx_invalid_multiple_licenses_keep_license_list(self):
        test_parser = test_module()
        sbom_string = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "type": "library",
                        "name": "custom-license",
                        "version": "1.0",
                        "licenses": [
                            {"license": {"id": "MIT"}},
                            {"license": {"name": "Custom Licence"}},
                        ],
                    }
                ],
            }
        )
        result = test_parser.parse(sbom_string)
        package = next(iter(result["packages"].values()))
        assert "licenselist" in package
        assert len(package["licenselist"]) == 2

    def test_parse_cyclonedx_multiple_licenses_uniform_acknowledgement(self):
        test_parser = test_module()
        sbom_string = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "type": "library",
                        "name": "concluded-license",
                        "version": "1.0",
                        "licenses": [
                            {"license": {"id": "MIT", "acknowledgement": "concluded"}},
                            {
                                "license": {
                                    "id": "Apache-2.0",
                                    "acknowledgement": "concluded",
                                }
                            },
                        ],
                    }
                ],
            }
        )
        result = test_parser.parse(sbom_string)
        package = next(iter(result["packages"].values()))
        assert package["licenseconcluded"] == "MIT AND Apache-2.0"
        assert "licensedeclared" not in package

    def test_parse_cyclonedx_multiple_licenses_mixed_acknowledgements_keep_list(self):
        test_parser = test_module()
        licenses = [
            {"license": {"id": "MIT", "acknowledgement": "concluded"}},
            {"license": {"id": "Apache-2.0", "acknowledgement": "declared"}},
        ]
        sbom_string = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "type": "library",
                        "name": "mixed-license",
                        "version": "1.0",
                        "licenses": licenses,
                        "purl": None,
                    }
                ],
            }
        )
        result = test_parser.parse(sbom_string)
        package = next(iter(result["packages"].values()))
        assert package.get("purl") is None
        assert package["licenselist"] == [license["license"] for license in licenses]

    def test_parse_cyclonedx_xml_multiple_licenses_uniform_acknowledgement(self):
        test_parser = test_module()
        sbom_string = """<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="library">
      <name>concluded-license</name>
      <version>1.0</version>
      <licenses>
        <license acknowledgement="concluded"><id>MIT</id></license>
        <license acknowledgement="concluded"><id>Apache-2.0</id></license>
      </licenses>
    </component>
  </components>
</bom>"""
        result = test_parser.parse(sbom_string)
        package = next(iter(result["packages"].values()))
        assert package["licenseconcluded"] == "MIT AND Apache-2.0"
        assert "licensedeclared" not in package

    def test_parse_cyclonedx_xml_multiple_licenses_mixed_acknowledgements_keep_list(self):
        test_parser = test_module()
        sbom_string = """<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="library">
      <name>mixed-license</name>
      <version>1.0</version>
      <licenses>
        <license acknowledgement="concluded"><id>MIT</id></license>
        <license acknowledgement="declared"><id>Apache-2.0</id></license>
      </licenses>
    </component>
  </components>
</bom>"""
        result = test_parser.parse(sbom_string)
        package = next(iter(result["packages"].values()))
        assert package["licenselist"] == [
            {"id": "MIT", "acknowledgement": "concluded"},
            {"id": "Apache-2.0", "acknowledgement": "declared"},
        ]

    def test_parse_cyclonedx_xml_expression_acknowledgement(self):
        test_parser = test_module()
        sbom_string = """<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="library">
      <name>expression-license</name>
      <version>1.0</version>
      <licenses>
        <expression acknowledgement="declared">MIT OR Apache-2.0</expression>
      </licenses>
    </component>
  </components>
</bom>"""
        result = test_parser.parse(sbom_string)
        package = next(iter(result["packages"].values()))
        assert package["licensedeclared"] == "MIT OR Apache-2.0"
        assert "licenseconcluded" not in package

    def test_parse_cyclonedx_multiple_affects_json(self):
        # A vulnerability with multiple affects entries records every affected
        # component (issue #99)
        test_parser = test_module()
        sbom_string = self._read_test_file("one-vuln-two-affects.cdx.json")
        result = test_parser.parse(sbom_string)
        vulnerabilities = result["vulnerabilities"]
        assert len(vulnerabilities) == 1
        record = vulnerabilities[0]
        assert record["id"] == "CVE-2019-12384"
        assert record["status"] == "not_affected"
        assert record["justification"] == "code_not_present"
        bom_ref_base = (
            "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#"
            "pkg:maven/com.fasterxml.jackson.core/jackson-databind@"
        )
        affects = record["affects"]
        assert len(affects) == 2
        assert sorted(entry["ref"] for entry in affects) == sorted(
            bom_ref_base + version for version in ("2.9.8", "2.9.9")
        )

    def test_parse_cyclonedx_affects_layouts_equivalent_json(self):
        # One vulnerability object with multiple affects entries provides the
        # same affected component data as one vulnerability object per affected
        # component, each with a single affects entry (issue #99)
        test_parser = test_module()
        affected = []
        for test_file in (
            "one-vuln-two-affects.cdx.json",
            "two-vulns-one-affects.cdx.json",
        ):
            sbom_string = self._read_test_file(test_file)
            result = test_parser.parse(sbom_string)
            affected.append(
                sorted(
                    (record["id"], entry["ref"], entry["version"])
                    for record in result["vulnerabilities"]
                    for entry in record.get("affects", [])
                )
            )
        assert len(affected[0]) == 2
        assert affected[0] == affected[1]

    def test_parse_cyclonedx_affects_versions_list_json(self):
        # The specification defines affects[].versions as a list of version
        # objects, with one affects entry per affected version
        sbom_string = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "vulnerabilities": [
                    {
                        "id": "CVE-2026-0001",
                        "affects": [
                            {
                                "ref": "component-a",
                                "versions": [{"version": "1.0"}, {"version": "2.0"}],
                            },
                        ],
                    }
                ],
            }
        )
        test_parser = test_module()
        result = test_parser.parse(sbom_string)
        vulnerabilities = result["vulnerabilities"]
        assert len(vulnerabilities) == 1
        affects = vulnerabilities[0]["affects"]
        assert len(affects) == 2
        assert sorted(entry["version"] for entry in affects) == ["1.0", "2.0"]
        for entry in affects:
            assert entry["ref"] == "component-a"

    def test_parse_cyclonedx_affects_versions_dict_json(self):
        # The historic dict form of affects[].versions is still supported
        sbom_string = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "vulnerabilities": [
                    {
                        "id": "CVE-2026-0001",
                        "affects": [
                            {"ref": "component-a", "versions": {"version": "1.5"}},
                        ],
                    }
                ],
            }
        )
        test_parser = test_module()
        result = test_parser.parse(sbom_string)
        vulnerabilities = result["vulnerabilities"]
        assert len(vulnerabilities) == 1
        assert vulnerabilities[0]["affects"] == [
            {"ref": "component-a", "version": "1.5"}
        ]

    def test_parse_cyclonedx_affects_range_and_status_json(self):
        # A version object has either a version or a range, and may have its
        # own status (issue #125)
        sbom_string = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "vulnerabilities": [
                    {
                        "id": "CVE-2026-0001",
                        "affects": [
                            {
                                "ref": "component-a",
                                "versions": [
                                    {"range": "vers:pypi/<1.0.1", "status": "affected"},
                                    {"version": "1.0.1", "status": "unaffected"},
                                    {"range": "vers:pypi/>=2.0"},
                                ],
                            },
                        ],
                    }
                ],
            }
        )
        test_parser = test_module()
        result = test_parser.parse(sbom_string)
        assert result["vulnerabilities"][0]["affects"] == [
            {
                "ref": "component-a",
                "version": None,
                "range": "vers:pypi/<1.0.1",
                "status": "affected",
            },
            {"ref": "component-a", "version": "1.0.1", "status": "unaffected"},
            {"ref": "component-a", "version": None, "range": "vers:pypi/>=2.0"},
        ]

    def test_parse_cyclonedx_affects_no_ref_json(self):
        # ref is optional in the specification, an affects entry without a ref
        # is skipped and does not inherit the ref of a previous entry
        sbom_string = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "vulnerabilities": [
                    {
                        "id": "CVE-2026-0001",
                        "affects": [
                            {"ref": "component-a"},
                            {"versions": {"version": "9.9"}},
                            {"ref": "component-b"},
                        ],
                    }
                ],
            }
        )
        test_parser = test_module()
        result = test_parser.parse(sbom_string)
        vulnerabilities = result["vulnerabilities"]
        assert len(vulnerabilities) == 1
        assert vulnerabilities[0]["affects"] == [
            {"ref": "component-a", "version": None},
            {"ref": "component-b", "version": None},
        ]

    def test_parse_cyclonedx_vulnerability_no_affects_json(self):
        # A vulnerability without an affects entry still produces a record
        sbom_string = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "vulnerabilities": [{"id": "CVE-2026-0001"}],
            }
        )
        test_parser = test_module()
        result = test_parser.parse(sbom_string)
        vulnerabilities = result["vulnerabilities"]
        assert len(vulnerabilities) == 1
        assert vulnerabilities[0]["id"] == "CVE-2026-0001"
        assert "affects" not in vulnerabilities[0]

    def test_parse_cyclonedx_vulnerability_empty_affects_json(self):
        # A vulnerability with an empty affects list still produces a record
        sbom_string = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "vulnerabilities": [{"id": "CVE-2026-0001", "affects": []}],
            }
        )
        test_parser = test_module()
        result = test_parser.parse(sbom_string)
        vulnerabilities = result["vulnerabilities"]
        assert len(vulnerabilities) == 1
        assert vulnerabilities[0]["id"] == "CVE-2026-0001"
        assert "affects" not in vulnerabilities[0]

    def test_parse_cyclonedx_missing_serial_number(self):
        sbom_string = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
            }
        )
        test_parser = test_module()
        result=test_parser.parse(sbom_string)
        document=result["document"]
        assert document.get_value("uuid") is not None

    @pytest.mark.parametrize(
        "valid_serial",
        [
            "urn:uuid:297a8425-f711-4759-87d8-453780e676d6",
            "urn:uuid:523190fa-ec1f-498a-ab34-4bcb8f9ceef8"
        ],
        )
    def test_parse_cyclonedx_valid_serial_number(
        self, valid_serial
    ):
        sbom_string = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "serialNumber": valid_serial,
            }
        )
        test_parser = test_module()
        result=test_parser.parse(sbom_string)
        document=result["document"]
        assert document.get_value("uuid") == valid_serial

    @pytest.mark.parametrize(
        "invalid_serial",
        [
            None,
            "",
            "serialnumber",
            "TEST",
            "urn:uuid:",
            "urn:uuid:test",
            "urn:uuid:297A8425-f711-4759-87d8-453780e676d6"
            "urn:uuid:297a8425-f711-4759-87d8",
            "urn:uuid:297a8425-f711-4759-87d8-453780e676d6_1234",

        ],
        )
    def test_parse_cyclonedx_replaces_invalid_serial_number(
        self, invalid_serial
    ):
        sbom_string = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "serialNumber": invalid_serial
            }
        )
        test_parser = test_module()
        result=test_parser.parse(sbom_string)
        document=result["document"]
        assert document.get_value("uuid") != invalid_serial
