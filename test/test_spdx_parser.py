import os
import pytest

from lib4sbom.spdx.spdx_parser import SPDXParser as test_module


class TestSPDX_Parser:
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

    def test_parse_spdx_tag(self):
        test_parser = test_module()
        sbom_string = self._read_test_file("spdx_test.spdx")
        result = test_parser.parse(sbom_string)
        assert len(result["packages"]) > 0

    def test_parse_spdx_json(self):
        test_parser = test_module()
        sbom_string = self._read_test_file("testapp.spdx.json")
        result = test_parser.parse(sbom_string)
        assert len(result["packages"]) == 4
        for name, version, _ in result["packages"]:
            assert name is not None
            assert version is not None
            assert isinstance(version, str)

    def test_parse_spdx_rdf(self):
        test_parser = test_module()
        sbom_string = self._read_test_file("spdx.spdx.rdf")
        result = test_parser.parse(sbom_string)
        assert len(result["packages"]) > 0

    def test_parse_spdx_yaml(self):
        test_parser = test_module()
        sbom_string = self._read_test_file("test.spdx.yaml")
        result = test_parser.parse(sbom_string)
        assert len(result["packages"]) > 0

    def test_parse_spdx_xml(self):
        test_parser = test_module()
        sbom_string = self._read_test_file("spdx.xml")
        result = test_parser.parse(sbom_string)
        assert len(result["packages"]) > 0