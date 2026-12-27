# SPDX-License-Identifier: Apache-2.0

import json

import pytest

from lib4sbom.data.document import SBOMDocument
from lib4sbom.data.package import SBOMPackage
from lib4sbom.generator import SBOMGenerator
from lib4sbom.parser import SBOMParser
from lib4sbom.sbom import SBOM

LICENSE_ID = "LicenseRef-my-license"
LICENSE_TEXT = "My license text"
SPDX3_NO_ASSERTION = (
    "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/NoAssertionLicense"
)


def create_sbom(package_license, licenses, concluded=None, license_name=None):
    package = SBOMPackage()
    package.set_name("example")
    package.set_id("example")
    package.set_version("1.0")
    package.set_licensedeclared(package_license, license_name)
    package.set_licenseconcluded(concluded or package_license, license_name)
    sbom = SBOM()
    sbom.add_document(SBOMDocument().get_document())
    sbom.add_packages({("example", "1.0"): package.get_package()})
    sbom.add_relationships([])
    sbom.add_licenses(licenses)
    return sbom.get_sbom()


def generate(
    sbom_data, filename, sbom_format="json", validate_license=False, sbom_type="spdx"
):
    SBOMGenerator(
        sbom_type=sbom_type, format=sbom_format, validate_license=validate_license
    ).generate(project_name="example", sbom_data=sbom_data, filename=str(filename))
    return filename.read_text(encoding="utf-8")


def generate_json(sbom_type, sbom_data, filename, validate_license=False):
    return json.loads(
        generate(
            sbom_data, filename, validate_license=validate_license, sbom_type=sbom_type
        )
    )


def parse(filename):
    parser = SBOMParser()
    parser.parse_file(str(filename))
    return parser.get_sbom()


def license_ids(spdx_document):
    return [
        license["licenseId"] for license in spdx_document["hasExtractedLicensingInfos"]
    ]


def spdx3_package_license(spdx3_document, relationship_type):
    # The license is either an element in the document or the id of a predefined license
    elements = {
        element["spdxId"]: element
        for element in spdx3_document["@graph"]
        if "spdxId" in element
    }
    relationships = [
        element
        for element in elements.values()
        if element.get("relationshipType") == relationship_type
    ]
    assert len(relationships) == 1
    assert len(relationships[0]["to"]) == 1
    license = relationships[0]["to"][0]
    return elements.get(license, license)


def cyclonedx_package_license(cyclonedx_document):
    licenses = cyclonedx_document["components"][0]["licenses"]
    assert len(licenses) == 1
    return licenses[0]


class TestSPDX_UserLicenses:
    @pytest.mark.parametrize("validate_license", [True, False])
    def test_json_keeps_user_license_id(self, tmp_path, validate_license):
        sbom = create_sbom(LICENSE_ID, [{"id": LICENSE_ID, "name": "My License"}])
        document = json.loads(
            generate(
                sbom, tmp_path / "sbom.spdx.json", validate_license=validate_license
            )
        )
        assert license_ids(document) == [LICENSE_ID]
        package = document["packages"][0]
        assert package["licenseDeclared"] == LICENSE_ID
        assert package["licenseConcluded"] == LICENSE_ID

    def test_tag_keeps_user_license_id(self, tmp_path):
        sbom = create_sbom(LICENSE_ID, [{"id": LICENSE_ID, "name": "My License"}])
        lines = generate(sbom, tmp_path / "sbom.spdx", sbom_format="tag").splitlines()
        assert f"LicenseID: {LICENSE_ID}" in lines
        assert f"PackageLicenseDeclared: {LICENSE_ID}" in lines
        assert f"PackageLicenseConcluded: {LICENSE_ID}" in lines

    @pytest.mark.parametrize("sbom_format", ["json", "tag"])
    def test_adds_preamble_to_user_license_id(self, tmp_path, sbom_format):
        sbom = create_sbom("MIT", [{"id": "my license", "name": "My License"}])
        output = generate(sbom, tmp_path / "sbom.spdx", sbom_format=sbom_format)
        assert LICENSE_ID in output

    def test_missing_license_id_is_generated(self, tmp_path):
        licenses = [
            {"name": "First License"},
            {"id": "LicenseRef-2", "name": "Second License"},
            {"id": "", "name": "Third License"},
        ]
        document = json.loads(
            generate(create_sbom("MIT", licenses), tmp_path / "sbom.spdx.json")
        )
        assert license_ids(document) == ["LicenseRef-1", "LicenseRef-2", "LicenseRef-3"]

    @pytest.mark.parametrize("name", ["my-license", "License", None])
    def test_expression_keeps_user_license_id(self, tmp_path, name):
        license = {"id": LICENSE_ID, "text": "My license text"}
        if name is not None:
            license["name"] = name
        expression = f"MIT AND {LICENSE_ID}"
        document = json.loads(
            generate(create_sbom(expression, [license]), tmp_path / "sbom.spdx.json")
        )
        assert document["packages"][0]["licenseDeclared"] == expression
        assert license_ids(document) == [LICENSE_ID]

    def test_expression_uses_id_for_license_name(self, tmp_path):
        sbom = create_sbom(
            "MIT AND (My License OR ISC)", [{"id": LICENSE_ID, "name": "My License"}]
        )
        document = json.loads(generate(sbom, tmp_path / "sbom.spdx.json"))
        assert (
            document["packages"][0]["licenseDeclared"]
            == f"MIT AND ({LICENSE_ID} OR ISC)"
        )

    def test_spdx_round_trip_keeps_license_id(self, tmp_path):
        sbom = create_sbom(LICENSE_ID, [{"id": LICENSE_ID, "name": "My License"}])
        first = tmp_path / "first.spdx.json"
        generate(sbom, first)
        document = json.loads(generate(parse(first), tmp_path / "second.spdx.json"))
        assert license_ids(document) == [LICENSE_ID]
        assert document["packages"][0]["licenseDeclared"] == LICENSE_ID


class TestSPDX3_UserLicenses:
    @pytest.mark.parametrize("validate_license", [True, False])
    @pytest.mark.parametrize("name", ["My License", None])
    def test_package_refers_to_user_license(self, tmp_path, validate_license, name):
        license = {"id": LICENSE_ID, "text": LICENSE_TEXT}
        if name is not None:
            license["name"] = name
        document = generate_json(
            "spdx3",
            create_sbom(LICENSE_ID, [license]),
            tmp_path / "sbom.spdx.json",
            validate_license=validate_license,
        )
        for relationship in ["hasDeclaredLicense", "hasConcludedLicense"]:
            package_license = spdx3_package_license(document, relationship)
            assert package_license["type"] == "expandedlicensing_CustomLicense"
            assert package_license["simplelicensing_licenseText"] == LICENSE_TEXT
            if name is not None:
                assert package_license["name"] == name

    @pytest.mark.parametrize("validate_license", [True, False])
    @pytest.mark.parametrize(
        "package_license",
        [
            "MIT AND ISC",
            f"MIT AND {LICENSE_ID}",
            "NOASSERTION",
            "Not a known license",
            "LicenseRef-not-provided",
        ],
    )
    def test_no_assertion_if_not_a_single_known_license(
        self, tmp_path, validate_license, package_license
    ):
        # License expressions aren't supported by the SPDX3 generator
        document = generate_json(
            "spdx3",
            create_sbom(package_license, [{"id": LICENSE_ID, "name": "My License"}]),
            tmp_path / "sbom.spdx.json",
            validate_license=validate_license,
        )
        for relationship in ["hasDeclaredLicense", "hasConcludedLicense"]:
            assert spdx3_package_license(document, relationship) == SPDX3_NO_ASSERTION

    @pytest.mark.parametrize("declared", ["MIT AND ISC", "NOASSERTION"])
    def test_declared_license_differs_from_concluded_user_license(
        self, tmp_path, declared
    ):
        sbom = create_sbom(
            declared, [{"id": LICENSE_ID, "name": "My License"}], concluded=LICENSE_ID
        )
        document = generate_json("spdx3", sbom, tmp_path / "sbom.spdx.json")
        concluded_license = spdx3_package_license(document, "hasConcludedLicense")
        assert concluded_license["name"] == "My License"
        assert (
            spdx3_package_license(document, "hasDeclaredLicense") == SPDX3_NO_ASSERTION
        )

    @pytest.mark.parametrize(
        "package_license, license_name, expected",
        [
            ("LicenseRef-1", None, "Second License"),
            ("First license text", "First License", "First License"),
            ("Third license text", "Third License", "Third License"),
        ],
    )
    def test_missing_license_id(
        self, tmp_path, package_license, license_name, expected
    ):
        licenses = [
            {"name": "First License"},
            {"id": "LicenseRef-1", "name": "Second License"},
            {"id": "", "name": "Third License"},
        ]
        sbom = create_sbom(package_license, licenses, license_name=license_name)
        document = generate_json("spdx3", sbom, tmp_path / "sbom.spdx.json")
        assert [
            element["name"]
            for element in document["@graph"]
            if element["type"] == "expandedlicensing_CustomLicense"
        ] == ["First License", "Second License", "Third License"]
        for relationship in ["hasDeclaredLicense", "hasConcludedLicense"]:
            assert spdx3_package_license(document, relationship)["name"] == expected

    @pytest.mark.parametrize(
        "package_license", ["Other License", "Other License 2+", "Used with care"]
    )
    def test_license_name_without_user_license(self, tmp_path, package_license):
        sbom = create_sbom(
            package_license,
            [{"id": "LicenseRef-1", "name": "My License"}],
            license_name=package_license,
        )
        document = generate_json("spdx3", sbom, tmp_path / "sbom.spdx.json")
        for relationship in ["hasDeclaredLicense", "hasConcludedLicense"]:
            assert spdx3_package_license(document, relationship) == SPDX3_NO_ASSERTION

    def test_keeps_user_license_from_cyclonedx(self, tmp_path):
        sbom = create_sbom(LICENSE_ID, [{"id": LICENSE_ID, "text": LICENSE_TEXT}])
        generate_json("cyclonedx", sbom, tmp_path / "sbom.cdx.json")
        document = generate_json(
            "spdx3", parse(tmp_path / "sbom.cdx.json"), tmp_path / "sbom.spdx.json"
        )
        package_license = spdx3_package_license(document, "hasConcludedLicense")
        assert package_license["type"] == "expandedlicensing_CustomLicense"
        assert package_license["name"] == LICENSE_ID
        assert package_license["simplelicensing_licenseText"] == LICENSE_TEXT

    def test_spdx_license_with_name(self, tmp_path):
        sbom = create_sbom("MIT", [], license_name="Name used by the package")
        document = generate_json("spdx3", sbom, tmp_path / "sbom.spdx.json")
        for relationship in ["hasDeclaredLicense", "hasConcludedLicense"]:
            package_license = spdx3_package_license(document, relationship)
            assert package_license["simplelicensing_licenseExpression"] == "MIT"

    @pytest.mark.parametrize("validate_license", [True, False])
    def test_keeps_spdx_license_from_cyclonedx(self, tmp_path, validate_license):
        generate_json("cyclonedx", create_sbom("MIT", []), tmp_path / "sbom.cdx.json")
        document = generate_json(
            "spdx3",
            parse(tmp_path / "sbom.cdx.json"),
            tmp_path / "sbom.spdx.json",
            validate_license=validate_license,
        )
        package_license = spdx3_package_license(document, "hasConcludedLicense")
        assert package_license["simplelicensing_licenseExpression"] == "MIT"


class TestCycloneDX_UserLicenses:
    def test_keeps_user_license_id_and_text(self, tmp_path):
        licenses = [
            {"name": "Other License", "text": "Other license text"},
            {"id": LICENSE_ID, "text": LICENSE_TEXT},
        ]
        document = generate_json(
            "cyclonedx", create_sbom(LICENSE_ID, licenses), tmp_path / "sbom.cdx.json"
        )
        license = cyclonedx_package_license(document)["license"]
        assert license["name"] == LICENSE_ID
        assert license["text"] == {"content": LICENSE_TEXT}

    def test_keeps_user_license_id_without_text(self, tmp_path):
        document = generate_json(
            "cyclonedx",
            create_sbom(LICENSE_ID, [{"id": LICENSE_ID}]),
            tmp_path / "sbom.cdx.json",
        )
        license = cyclonedx_package_license(document)["license"]
        assert license["name"] == LICENSE_ID
        assert "text" not in license

    def test_expression_keeps_user_license_id(self, tmp_path):
        expression = f"MIT AND {LICENSE_ID}"
        document = generate_json(
            "cyclonedx",
            create_sbom(expression, [{"id": LICENSE_ID, "text": LICENSE_TEXT}]),
            tmp_path / "sbom.cdx.json",
        )
        assert cyclonedx_package_license(document)["expression"] == expression

    @pytest.mark.parametrize(
        "sbom_type, filename",
        [("cyclonedx", "first.cdx.json"), ("spdx", "first.spdx.json")],
    )
    def test_keeps_user_license_from_sbom(self, tmp_path, sbom_type, filename):
        sbom = create_sbom(LICENSE_ID, [{"id": LICENSE_ID, "text": LICENSE_TEXT}])
        generate_json(sbom_type, sbom, tmp_path / filename)
        document = generate_json(
            "cyclonedx", parse(tmp_path / filename), tmp_path / "second.cdx.json"
        )
        license = cyclonedx_package_license(document)["license"]
        assert license["name"] == LICENSE_ID
        assert license["text"] == {"content": LICENSE_TEXT}
