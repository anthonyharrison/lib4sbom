import pytest

from lib4sbom.generator import SBOMGenerator as test_module


class TestGenerator:

    @pytest.mark.parametrize(
        "format, expected_format",
            (
                ("tag", "tag"),
                ("json", "json"),
                ("yaml", "yaml"),
                ("xml", "json"),
                ("txt", "json"),
                ("TAG", "tag"),
                ("JSON", "json"),
                ("YAML", "yaml"),
                ("XML", "json"),
                ("TXT", "json"),
            ),
        )
    def test_get_format_spdx(self, format, expected_format):
        testgen = test_module(format=format)
        assert testgen.get_format() == expected_format

    @pytest.mark.parametrize(
        "format, expected_format",
            (
                ("tag", "json"),
                ("json", "json"),
                ("yaml", "json"),
                ("xml", "json"),
                ("txt", "json"),
                ("TAG", "json"),
                ("JSON", "json"),
                ("YAML", "json"),
                ("XML", "json"),
                ("TXT", "json"),
            ),
        )

    def test_get_format_spdx3(self, format, expected_format):
        testgen = test_module(format=format, sbom_type="spdx3")
        assert testgen.get_format() == expected_format

    @pytest.mark.parametrize(
        "format, expected_format",
            (
                ("tag", "json"),
                ("json", "json"),
                ("yaml", "json"),
                ("xml", "json"),
                ("txt", "json"),
                ("TAG", "json"),
                ("JSON", "json"),
                ("YAML", "json"),
                ("XML", "json"),
                ("TXT", "json"),
            ),
        )
    def test_get_format_cyclonedx(self, format, expected_format):
        testgen = test_module(format=format, sbom_type="cyclonedx")
        assert testgen.get_format() == expected_format

    def test_get_type(self):
        testgen = test_module()
        assert testgen.get_type() == "spdx"

    def test_generate(self):
        testgen = test_module()
        sbom_data = {}
        testgen.generate("testapp", sbom_data)
        assert testgen.get_sbom() is None

    def test_get_sbom(self):
        testgen = test_module()
        assert testgen.get_sbom() is None

    # def test_generate_spdx(self):
    #     assert False

    # def test_get_spdx(self):
    #     assert False

    # def test_get_relationships(self):
    #     assert False

    # def test_get_cyclonedx(self):
    #     assert False

    # def test_generate_cyclonedx(self):
    #     assert False
