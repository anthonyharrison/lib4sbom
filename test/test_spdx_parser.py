import json
import os

import pytest
import yaml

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

    @pytest.mark.parametrize("dump", [json.dumps, yaml.safe_dump])
    def test_document_describes_without_relationships(self, dump):
        data = json.loads(self._read_test_file("testapp.spdx.json"))
        expected = test_module().parse(dump(data))["relationships"]
        data["documentDescribes"] = [
            rel["relatedSpdxElement"] for rel in data.pop("relationships")
        ]

        result = test_module().parse(dump(data))
        assert len(expected) == 4
        assert result["relationships"] == expected

    def test_document_describes_supplements_explicit_relationships(self):
        data = json.loads(self._read_test_file("testapp.spdx.json"))
        doc = data["SPDXID"]
        first, second, third, _ = [p["SPDXID"] for p in data["packages"]]
        # The first two packages have the same name but distinct IDs.
        data["relationships"] = [
            data["relationships"][0],
            {
                "spdxElementId": third,
                "relationshipType": "DESCRIBED_BY",
                "relatedSpdxElement": doc,
            },
            {
                "spdxElementId": first,
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": second,
            },
        ]
        data["documentDescribes"] = [first, second, third, second]

        result = test_module().parse(json.dumps(data))
        assert [
            (r["source_id"], r["type"], r["target_id"]) for r in result["relationships"]
        ] == [
            (doc, "DESCRIBES", first),
            (third, "DESCRIBED_BY", doc),
            (first, "DEPENDS_ON", second),
            (doc, "DESCRIBES", second),
        ]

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
