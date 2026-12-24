# SPDX-License-Identifier: Apache-2.0

import json

import pytest

from lib4sbom.data.document import SBOMDocument
from lib4sbom.data.package import SBOMPackage
from lib4sbom.generator import SBOMGenerator
from lib4sbom.parser import SBOMParser
from lib4sbom.sbom import SBOM

LICENSE_ID = "LicenseRef-my-license"


def create_sbom(package_license, licenses):
    package = SBOMPackage()
    package.set_name("example")
    package.set_id("example")
    package.set_version("1.0")
    package.set_licensedeclared(package_license)
    package.set_licenseconcluded(package_license)
    sbom = SBOM()
    sbom.add_document(SBOMDocument().get_document())
    sbom.add_packages({("example", "1.0"): package.get_package()})
    sbom.add_relationships([])
    sbom.add_licenses(licenses)
    return sbom.get_sbom()


def generate(sbom_data, filename, sbom_format="json", validate_license=False):
    SBOMGenerator(
        sbom_type="spdx", format=sbom_format, validate_license=validate_license
    ).generate(project_name="example", sbom_data=sbom_data, filename=str(filename))
    return filename.read_text(encoding="utf-8")


def license_ids(spdx_document):
    return [
        license["licenseId"] for license in spdx_document["hasExtractedLicensingInfos"]
    ]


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
        parser = SBOMParser()
        parser.parse_file(str(first))
        document = json.loads(
            generate(parser.get_sbom(), tmp_path / "second.spdx.json")
        )
        assert license_ids(document) == [LICENSE_ID]
        assert document["packages"][0]["licenseDeclared"] == LICENSE_ID
