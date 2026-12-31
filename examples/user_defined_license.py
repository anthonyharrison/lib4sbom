import json
import tempfile
import os

from lib4sbom.data.document import SBOMDocument
from lib4sbom.data.package import SBOMPackage
from lib4sbom.generator import SBOMGenerator
from lib4sbom.sbom import SBOM

LICENSE_ID = "LicenseRef-my-licence"

package = SBOMPackage()
package.set_name("example")
package.set_id("example")
package.set_version("1.0")
package.set_licensedeclared(LICENSE_ID)
package.set_licenseconcluded(LICENSE_ID)

sbom = SBOM()
sbom.add_document(SBOMDocument().get_document())
sbom.add_packages({("example", "1.0"): package.get_package()})
sbom.add_relationships([])
sbom.add_licenses([{"id": LICENSE_ID, "name": "My License", "text": "My license text"}]) # User defined license, passed with an explicit id

out = os.path.join("/tmp", "sbom.spdx.json")
SBOMGenerator(sbom_type="spdx", format="json", validate_license=False).generate(
    project_name="example", sbom_data=sbom.get_sbom(), filename=out
)