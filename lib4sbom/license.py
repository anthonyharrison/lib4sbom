# Copyright (C) 2026 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0


import json
import os
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=None)
def _load_json(filename):
    # The license data does not change, so each file is only loaded once
    with open(filename, "r", encoding="utf-8") as f:
        return json.load(f)


class LicenseScanner:
    DEFAULT_LICENSE = "UNKNOWN"
    SPDX_LICENSE_VERSION = "3.28.0"

    def __init__(self):
        # Load licenses
        license_dir, filename = os.path.split(__file__)
        self.licenses = {}
        license_path = os.path.join(license_dir, "license_data", "spdx_licenses.json")
        if self._check_file(license_path):
            self.licenses = _load_json(license_path)
        self.exceptions = {}
        exception_path = os.path.join(
            license_dir, "license_data", "spdx_exceptions.json"
        )
        if self._check_file(exception_path):
            self.exceptions = _load_json(exception_path)
        # Set up list of license synonyms
        synonym_file = os.path.join(license_dir, "license_data", "license_synonyms.txt")
        self.license_synonym = {}
        if self._check_file(synonym_file):
            self.synonym_setup(synonym_file, self.license_synonym)
        # Set up type of licenses
        type_file = os.path.join(license_dir, "license_data", "license_type.txt")
        self.license_type = {}
        if self._check_file(type_file):
            self.synonym_setup(type_file, self.license_type)
        self.license_text_path = os.path.join(license_dir, "license_data", "text")

    def _check_file(self, filename):
        # Check path exists and is a valid file
        return os.path.exists(filename)

    def synonym_setup(self, filename, data_list):
        with open(filename, "r", encoding="utf-8") as f:
            lines = f.readlines()
            for line in lines:
                if line.startswith("#"):
                    # Comment so ignore
                    continue
                elif line.startswith("["):
                    license = line.replace("[", "").replace("]", "").strip()
                else:
                    # Store all synonyms in upper case
                    data_list[line.strip().upper()] = license

    def get_license_list(self):
        return self.licenses.get("licenses", [])

    def get_license_version(self):
        if self.licenses.get("licenseListVersion") is not None:
            license_version_release = self.licenses.get("licenseListVersion")
            return license_version_release
        return self.SPDX_LICENSE_VERSION

    def check_synonym(self, license):
        # Look for synonyms. Check done in uppercase to handle mixed case license identifiers
        return self.license_synonym.get(license.upper(), None)

    def find_license_id(self, license):
        # Search list of SPDX licenses to find match
        # Handle special cases
        if len(license) == 0:
            return self.DEFAULT_LICENSE
        elif license.upper() in ["NOASSERTION", self.DEFAULT_LICENSE]:
            # Ignore non-SPDX licenses
            return self.DEFAULT_LICENSE
        elif license.upper() == "NONE":
            # Maintain value
            return license.upper()
        elif license.startswith("LicenseRef"):
            # Don't process SPDX user defined licenses
            return license
        # Look for synonyms
        license_id = self.check_synonym(license)
        if license_id is not None:
            return license_id
        # Deprecated license ids are still valid
        if self.deprecated(license):
            return license
        if self.license_exception(license):
            # Check valid exception included
            return self.exception_processing(license)
        return self._validate_license(license)

    def _handle_later(self, license):
        # Some licences have + appended to indicate 'or-later':
        return license[:-1] if license[-1] == "+" else license

    def orlater(self, license):
        return self._handle_later(license) != license

    def _validate_license(self, license):
        license_id = self.check_synonym(license)
        if license_id is None:
            license_id = license
        if self.orlater(license):
            license_id = self._handle_later(license)
        extra = "+" if self.orlater(license) else ""
        for lic in self.get_license_list():
            # Comparisons ignore case of provided license text
            if lic["licenseId"].lower() == license_id.lower():
                return f"{lic['licenseId']}{extra}"
            elif lic["name"].lower() == license_id.lower():
                return f"{lic['licenseId']}{extra}"
        return self.DEFAULT_LICENSE

    def get_license_text(self, license_id):
        license_id = self._handle_later(license_id)
        license_text = ""
        filename = f"{self.license_text_path}/{license_id.lower()}.html"
        # check filename exists
        if self._check_file(filename):
            license_text = Path(filename).read_text(encoding="utf-8")
        return license_text

    def get_license_name(self, license_id):
        # Assume that license_id is a valid SPDX id
        if license_id != self.DEFAULT_LICENSE:
            license_id = self._handle_later(license_id)
            for lic in self.get_license_list():
                if lic["licenseId"] == license_id:
                    return lic["name"]
        return ""  # License not found

    def get_license_url(self, license_id):
        # Assume that license_id is a valid SPDX id
        if self.license_exception(license_id):
            # Extract license
            license_id = license_id.split(" ")[0]
        license_id = self._handle_later(license_id)
        if license_id != self.DEFAULT_LICENSE:
            for lic in self.get_license_list():
                # License URL is in the seeAlso field.
                # If multiple entries, just return first one
                if lic["licenseId"] == license_id:
                    return lic["seeAlso"][0]
        return None  # License not found

    def osi_approved(self, license_id):
        # Assume that license_id is a valid SPDX id
        if license_id != self.DEFAULT_LICENSE:
            license_id = self._handle_later(license_id)
            for lic in self.get_license_list():
                if lic["licenseId"] == license_id:
                    return lic["isOsiApproved"]
        return False  # License not found

    def deprecated(self, license_id):
        # Assume that license_id is a valid SPDX id
        if license_id != self.DEFAULT_LICENSE:
            license_id = self._handle_later(license_id)
            for lic in self.get_license_list():
                if lic["licenseId"] == license_id and lic["isDeprecatedLicenseId"]:
                    return True
        return False  # License not found

    # License expression processing

    def _expression_split(self, expression):
        # Split expression into a list using words in keyword list as separators
        boolean_operator = ["AND", "OR"]
        result = []
        working = expression.replace("(", "").replace(")", "").split(" ")
        word = ""
        for item in working:
            if len(item) == 0:
                continue
            if item.upper() in boolean_operator:
                # Store word in list
                if word not in result:
                    result.append(word)
                word = ""
            elif len(word) > 0:
                word = word + " " + item
            else:
                word = item
        # Store last word if available
        if len(word) > 0:
            if word not in result:
                result.append(word)
        return result

    def find_license(self, license_expression):
        # Multiple licenses can be specified and connected using boolean logic.
        # This will preserve any brackets and boolean operators included in the expression
        # Ensure case of operators is uppercase
        if license_expression is None:
            return "NOASSERTION"
        updated_expression = (
            license_expression.replace(" or ", " OR ")
            .replace(" Or ", " OR ")
            .replace(" and ", " AND ")
            .replace(" And ", " AND ")
            .replace("  ", " ")
            .replace("( ", "(")
            .replace(" )", ")")
            .replace("MIT/Apache-2.0", "MIT OR Apache-2.0")
            .replace("Apache-2.0/MIT", "Apache-2.0 OR MIT")
            .replace("Unlicense/MIT", "Unlicense OR MIT")
            .replace("MIT/Unlicense", "MIT OR Unlicense")
            .strip()
        )
        # Remove brackets and split into elements (separated by boolean operators)
        license_information = self._expression_split(updated_expression)
        # Now process license information and build up list of valid licenses
        license_data = []
        for license in license_information:
            # Assume we have a license!
            validated_license = self.find_license_id(license)
            license_data.append(validated_license)
            # Update expression if necessary if valid license found
            if validated_license not in [self.DEFAULT_LICENSE, "NONE"]:
                updated_expression = updated_expression.replace(
                    license, validated_license
                )
        # Return expression if all licenses are valid
        return (
            "NOASSERTION"
            if len(updated_expression) == 0 or self.DEFAULT_LICENSE in license_data
            else updated_expression.replace("  ", " ")
            .replace("( ", "(")
            .replace(" )", ")")
        )

    def license_expression(self, expression):
        # Determine if license expression contains multiple elements
        return len(self._expression_split(expression)) > 1

    def compound_license_expression(self, expression):
        # License exceptions, boolean expressions, and non-enumerated or-later
        # operators cannot use a bare SPDX license id.
        return (
            self.license_expression(expression)
            or self.license_exception(expression)
            or (self.orlater(expression) and not self.valid_spdx_license(expression))
        )

    def license_conjunction(self, licenses):
        # Combine multiple license identifiers into a valid SPDX AND expression.
        # Compound terms are parenthesised so their original precedence is preserved.
        license_terms = []
        license_count = 0
        for license in licenses:
            if license is None:
                continue
            license = str(license).strip()
            if len(license) == 0:
                continue
            license = self.find_license(license)
            if license in ["NOASSERTION", "NONE", self.DEFAULT_LICENSE]:
                return None
            license_count += 1
            if license not in license_terms:
                license_terms.append(license)
        if len(license_terms) < 2:
            if license_count > 1 and len(license_terms) == 1:
                return license_terms[0]
            return None

        expression = " AND ".join(
            (
                f"({license})"
                if self.license_expression(license) or self.license_exception(license)
                else license
            )
            for license in license_terms
        )
        valid_expression = self.find_license(expression)
        if valid_expression in ["NOASSERTION", "NONE", self.DEFAULT_LICENSE]:
            return None
        return valid_expression

    def _update_exception(self, license):
        return license.replace(" with ", " WITH ").replace(" With ", " WITH ")

    def license_exception(self, license):
        return " WITH " in self._update_exception(license)

    def _validate_exception(self, exception_id):
        for exception in self.exceptions.get("exceptions", []):
            # Comparisons ignore case of provided exception text
            if exception["licenseExceptionId"].lower() == exception_id.lower():
                return exception["licenseExceptionId"]
            elif exception["name"].lower() == exception_id.lower():
                return exception["licenseExceptionId"]
        return None

    def get_license_from_exception(self, license):
        if self.license_exception(license):
            updated_license = self._update_exception(license)
            license_id = self._validate_license(updated_license.split(" WITH ")[0])
            if license_id != self.DEFAULT_LICENSE:
                return license_id
        return None

    def exception_processing(self, license):
        if self.license_exception(license):
            # Assume format is <licence> WITH <exception>
            # Check license and then exception
            updated_license = self._update_exception(license)
            valid_license = self._validate_license(updated_license.split(" WITH ")[0])
            if valid_license == self.DEFAULT_LICENSE:
                return valid_license
            # There is a valid license, so now check exception
            exception_id = updated_license.split(" WITH ")[1]
            valid_exception = self._validate_exception(exception_id)
            if valid_exception is not None:
                return f"{valid_license} WITH {valid_exception}"
            return self.DEFAULT_LICENSE
        return None

    def get_exception(self, license_with_exception):
        if self.license_exception(license_with_exception):
            return self._validate_exception(
                self._update_exception(license_with_exception).split(" WITH ")[1]
            )
        return None

    def get_exception_text(self, exception_id):
        if self._validate_exception(exception_id):
            return self.get_license_text(exception_id)
        return ""

    def get_exception_url(self, exception_id):
        # Assume that exception_id is a valid id
        for exception in self.exceptions.get("exceptions", []):
            # Comparisons ignore case of provided exception text
            if exception["licenseExceptionId"] == exception_id:
                return exception["seeAlso"][0]
        return None

    def get_license_type(self, license):
        # Default is UNKNOWN
        license_id = self.find_license_id(license)
        license_id = self._handle_later(license_id)
        if self.license_exception(license):
            # Extract licence component is exception detected
            license_id = self._validate_license(license.split(" ")[0])
        return self.license_type.get(license_id.upper(), "unknown").upper()

    def get_license_category(self, license_list):
        # For each license
        if license_list is None or len(license_list) == 0:
            return "UNKNOWN"
        license_category = {}
        for license in license_list:
            # License may be an expression
            if license is not None:
                for license_element in self._expression_split(license):
                    category = self.get_license_type(license_element)
                    license_category[category] = license_category.get(category, 0) + 1
        category = (
            "maximalcopyleft",
            "networkcopyleft",
            "copyleft",
            "weakcopyleft",
            "permissive",
            "publicdomain",
            "unknown",
        )
        # Return most onerous category of license found
        for c in category:
            if license_category.get(c.upper()) is not None:
                return c.upper()
        return "UNKNOWN"

    def valid_spdx_license(self, license_id):
        for lic in self.get_license_list():
            # Comparisons ignore case of provided license text
            if lic["licenseId"].lower() == license_id.lower():
                return True
        return False

    def expression_license_list(self, expression):
        license_list = []
        for lic in self._expression_split(expression):
            license_list.append(self.find_license(lic))
        return license_list
        # return self._expression_split(expression)
