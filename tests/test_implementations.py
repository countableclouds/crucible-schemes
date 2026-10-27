import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from crucible_schemes import catalogue as c, implementations as impl
from crucible_schemes.evidence import audit_package_binding
from crucible_schemes.materialize import prepare


class ImplementationTests(unittest.TestCase):
    def setUp(self):
        self.definition = c.construction("teaching-dh-kem", "7")
        self.config = self.definition["configurations"][0]

    def register_pair(self, root):
        backend = copy.deepcopy(impl.select(self.definition)["backend"])
        raw = (c.ROOT / backend["adapter"]).read_text()
        for identifier in ("a", "b"):
            source = root / f"implementations/{identifier}.c"
            source.parent.mkdir(exist_ok=True)
            source.write_text(raw + f"\n/* Packaging fixture {identifier}. */\n")
            backend["adapter"] = str(source.relative_to(root))
            impl.register(self.definition, identifier, copy.deepcopy(backend), root=root)

    def test_swapping_default_keeps_configuration_and_archived_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); self.register_pair(root)
            first = prepare(self.definition, self.config, root / "old", "a", root=root)
            index = root / "schemes/teaching-dh-kem/constructions/7/implementations.json"
            value = c.read(index); value["default"] = "b"; index.write_text(json.dumps(value))
            second = prepare(self.definition, self.config, root / "new", root=root)
            self.assertEqual(first["configuration"], second["configuration"])
            self.assertNotEqual(first["package_id"], second["package_id"])
            self.assertNotEqual(first["implementation"]["sha256"], second["implementation"]["sha256"])
            from kemkit import contract
            # Even removing current registry access cannot change archived interpretation.
            with patch.object(impl, "registry", side_effect=AssertionError("Current defaults are irrelevant")):
                for name in ("old", "new"):
                    p = root / name
                    self.assertEqual(audit_package_binding(contract.load(p), c.read(p / "specification.txt"))["id"], self.config["id"])

    def test_source_changes_require_a_new_revision_and_do_not_change_old_package(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); self.register_pair(root)
            prepare(self.definition, self.config, root / "old", "a", root=root)
            (root / "implementations/a.c").write_text("changed source")
            with self.assertRaisesRegex(ValueError, "source changed"):
                impl.select(self.definition, "a", root=root)
            # The unrelated implementation is still selectable.
            self.assertEqual(impl.select(self.definition, "b", root=root)["id"], "b")
            from kemkit import contract
            audit_package_binding(contract.load(root / "old"), c.read(root / "old/specification.txt"))

    def test_archived_adapter_and_descriptor_cannot_be_substituted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); self.register_pair(root)
            prepare(self.definition, self.config, root / "old", "a", root=root)
            from kemkit import contract
            p = root / "old"; spec = c.read(p / "specification.txt")
            descriptor = c.read(p / "implementation.json"); descriptor["id"] = "b"
            (p / "implementation.json").write_text(json.dumps(descriptor))
            with self.assertRaisesRegex(ValueError, "identity mismatch"):
                audit_package_binding(contract.load(p), spec)
            descriptor["id"] = "a"; (p / "implementation.json").write_text(json.dumps(descriptor))
            (p / "adapter.c").write_text("substituted source")
            with self.assertRaisesRegex(ValueError, "adapter differs"):
                audit_package_binding(contract.load(p), spec)

    def test_legacy_audit_does_not_read_current_default(self):
        p = next((c.ROOT / "evidence/runs/linux-reference-v2").glob("*/package"))
        from kemkit import contract
        with patch.object(impl, "registry", side_effect=AssertionError("Legacy data must use its frozen mapping")):
            audit_package_binding(contract.load(p), c.read(p / "specification.txt"))

    def test_duplicate_revision_and_wrong_construction_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); self.register_pair(root)
            snap = impl.select(self.definition, "a", root=root)
            with self.assertRaisesRegex(ValueError, "already exists"):
                impl.register(self.definition, "a", snap["backend"], root=root)
            snap["specification_sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "different construction"):
                impl.validate(snap, self.definition)


if __name__ == "__main__":
    unittest.main()
