from lib4sbom.parser import SBOMParser

for name in ("samples/cyclonedx.xml", "samples/cdx_1.5.json", "samples/cdx_1.6.json"):
    parser = SBOMParser(sbom_type="cyclonedx")
    parser.parse_file(name)
    doc = parser.get_document()
    print(name, doc.get("uuid"), doc.get("bom_version"))