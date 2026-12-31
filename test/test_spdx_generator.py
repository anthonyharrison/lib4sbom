import pytest

from lib4sbom.spdx.spdx_generator import SPDXGenerator as test_module
from lib4sbom.spdx.spdx3_generator import SPDX3Generator as test_module3

class TestSPDX_Generator:
    # def test_show(self):
    #     assert False

    # def test_getBOM(self):
    #     assert False

    # def test_getRelationships(self):
    #     assert False

    # def test_generateTag(self):
    #     assert False

    # def test_generateComment(self):
    #     assert False

    # def test_generateTime(self):
    #     assert False

    # def test_generateTagDocumentHeader(self):
    #     assert False

    # def test_generateJSONDocumentHeader(self):
    #     assert False

    # def test_generateDocumentHeader(self):
    #     assert False

    # def test_package_ident(self):
    #     assert False

    # def test_file_ident(self):
    #     assert False

    # def test_license_ident(self):
    #     assert False

    # def test_generateTagPackageDetails(self):
    #     assert False

    # def test_generateJSONPackageDetails(self):
    #     assert False

    # def test_generateTagFileDetails(self):
    #     assert False

    # def test_generateJSONFileDetails(self):
    #     assert False

    # def test_generatePackageDetails(self):
    #     assert False

    # def test_generateFileDetails(self):
    #     assert False

    # def test_generateRelationship(self):
    #     assert False

    # def test_showRelationship(self):
    #     assert False

    def test_generate_component_version_values_are_strings_tag(self):
        # CycloneDX requires version values to be strings
        generator = test_module(validate_license = False)
        component_data = {
            "type": "application",
            "supplier": None,
            "version": None,
            "bom-ref": None,
            "timestamp": "2026-01-01T00:00:00Z",
            "creator": None,
            "lifecycle": None,
        }
        sbom_id = generator.generateDocumentHeader("testapp")
        package = {
            "name": "example",
            "version": 1,
            "type": "library",
        }
        generator.generatePackageDetails(package['name'], "1-example", package, sbom_id, "DESCRIBES")
        assert 'PackageVersion: 1' in generator.getBOM()

    def test_generate_component_version_values_are_strings_json(self):
        # CycloneDX requires version values to be strings
        generator = test_module(validate_license = False, spdx_format="json")
        component_data = {
            "type": "application",
            "supplier": None,
            "version": None,
            "bom-ref": None,
            "timestamp": "2026-01-01T00:00:00Z",
            "creator": None,
            "lifecycle": None,
        }
        sbom_id = generator.generateDocumentHeader("testapp")
        package = {
            "name": "example",
            "version": 1,
            "type": "library",
        }
        generator.generatePackageDetails(package['name'], "1-example", package, sbom_id, "DESCRIBES")
        package = generator.getBOM()["packages"][0]
        assert package['versionInfo'] == '1'

    def test_generate_component_version_values_are_strings_jsonld(self):
        # CycloneDX requires version values to be strings
        generator = test_module3(validate_license = False,)
        component_data = {
            "type": "application",
            "supplier": None,
            "version": None,
            "bom-ref": None,
            "timestamp": "2026-01-01T00:00:00Z",
            "creator": None,
            "lifecycle": None,
        }
        sbom_id = generator.generateDocumentHeader("testapp")
        package = {
            "name": "example",
            "version": 1,
            "type": "library",
        }
        generator.generatePackageDetails(package['name'], "1-example", package, sbom_id, "DESCRIBES")
        package = generator.getBOM()["@graph"]
        for p in package:
            if p['type'] == 'software_Package':
                assert isinstance(p['software_packageVersion'], str)
                assert p['software_packageVersion'] == '1'

