import copy
from pathlib import Path
import tempfile
import unittest

from crucible_schemes import catalogue as c
from crucible_schemes.evidence import audit_package_binding
from crucible_schemes.materialize import prepare, native_parameters


class MaterializationTests(unittest.TestCase):
    def test_structured_parameters_are_not_silently_dropped(self):
        definition = c.construction("teaching-dh-kem", "7")
        row = copy.deepcopy(definition["configurations"][0])
        row["parameters"]["extra_structure"] = [1,2,3]
        with self.assertRaisesRegex(ValueError, "Structured native parameters"):
            native_parameters(definition, row)

    def test_separate_setup_cannot_disappear_into_ordinary_kem_profile(self):
        definition = c.construction("dhkem-x25519", "1")
        row = copy.deepcopy(definition["configurations"][0])
        row["setup"] = {"kind": "public-setup", "delivery_bytes": 128, "description": "Fixture"}
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "package"
            with self.assertRaisesRegex(ValueError, "explicit protocol"):
                prepare(definition, row, target)
            self.assertFalse(target.exists())

    def test_measured_package_must_bind_declared_codec_sizes(self):
        definition = c.construction("dhkem-x25519", "1")
        row = definition["configurations"][0]
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "package"
            prepare(definition, row, target)
            from kemkit import contract
            package = contract.load(target)
            specification = c.read(target / "specification.txt")
            self.assertEqual(audit_package_binding(package, specification)["id"], row["id"])
            package["manifest"]["encodings"]["public_key"]["bytes"] += 1
            with self.assertRaisesRegex(ValueError, "codecs differ"):
                audit_package_binding(package, specification)

    def test_unchanged_configuration_label_cannot_hide_other_native_parameters(self):
        definition = c.construction("dhkem-x25519", "1")
        row = definition["configurations"][0]
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "package"
            prepare(definition, row, target)
            from kemkit import contract
            package = contract.load(target)
            package["configurations"][0]["parameters"]["kem_id"] = 99
            with self.assertRaisesRegex(ValueError, "Native parameters"):
                audit_package_binding(package, c.read(target / "specification.txt"))


if __name__ == "__main__":
    unittest.main()
