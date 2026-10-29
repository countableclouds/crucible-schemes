"""Fail-closed run-scoped dependency transfers, with no native fixture build."""
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from crucible_schemes import catalogue as c, shared_dependencies as shared, workflow

spec = importlib.util.spec_from_file_location("prepare_shared", c.ROOT / "scripts/prepare_shared_dependencies.py")
prepare = importlib.util.module_from_spec(spec);spec.loader.exec_module(prepare)
spec = importlib.util.spec_from_file_location("evaluate_shared", c.ROOT / "scripts/evaluate_on_ci.py")
evaluate = importlib.util.module_from_spec(spec);spec.loader.exec_module(evaluate)


class SharedDependencyTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory();self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name);self.destination = self.base / "run/1"
        self.root = self.destination / "oqs";self.root.mkdir(parents=True)
        self.source = {"repository": "fixture", "commit": "a" * 40, "run_id": "123", "run_attempt": "1", "producer_sha256": "b" * 64}
        self.abi = {"compiler": "exact tool digest", "target": "x86_64-linux", "headers": "exact headers"}
        for path, data in {"build/lib/liboqs.a": b"library", "build/include/oqs/header.h": b"header",
                           "build/CMakeCache.txt": b"OQS_OPT_TARGET:STRING=generic\nOQS_DIST_BUILD:BOOL=OFF\n",
                           "build/tests/kat_kem": b"executable", "source/pinned.c": b"source"}.items():
            file = self.root / path;file.parent.mkdir(parents=True, exist_ok=True);file.write_bytes(data)
        (self.root / "build/tests/kat_kem").chmod(0o755)
        (self.root / "build/include/alias.h").symlink_to("oqs/header.h")
        recipe = shared.RECIPES["liboqs"]
        record = {"format": "crucible-dependency-build-v1", "source_archive_sha256": recipe["archive_sha256"], "source_url": recipe["url"],
                  "builder_sha256": workflow.sha(c.ROOT / "scripts" / recipe["builder"]),
                  "library": str(self.root / "build/lib/liboqs.a"),
                  "library_sha256": workflow.sha(self.root / "build/lib/liboqs.a"),
                  "include": str(self.root / "build/include")}
        workflow.write(self.root / "artifact.json", record)
        self.archive = self.base / "liboqs.tar.gz"
        self.digest = shared.pack(self.root, self.archive, "liboqs", self.source, self.abi, {"phases": []})
        shutil.rmtree(self.root)

    def restore(self, **changes):
        args = dict(archive_path=self.archive, expected_sha256=self.digest, name="liboqs", source=self.source, abi=self.abi, base=self.destination)
        args.update(changes)
        return shared.restore(**args)

    def rewrite(self, edit):
        with tarfile.open(self.archive) as archive:
            items = [(item, archive.extractfile(item).read() if item.isfile() else None) for item in archive]
        edit(items)
        self.archive.unlink()
        with tarfile.open(self.archive, "w:gz") as archive:
            for item, raw in items:
                if raw is not None:item.size = len(raw)
                archive.addfile(item, io.BytesIO(raw) if raw is not None else None)

    def test_two_independent_consumers_restore_identical_paths_and_bytes(self):
        for _ in range(2):
            root, manifest = self.restore()
            self.assertEqual(shared.inventory(root), manifest["inventory"])
            self.assertTrue(os.access(root / "build/tests/kat_kem", os.X_OK))
            self.assertEqual((root / "build/include/alias.h").read_bytes(), b"header")
            self.assertEqual(json.loads((root / "artifact.json").read_text())["library"], str(root / "build/lib/liboqs.a"))
            shutil.rmtree(root)

    def test_archive_and_manifest_cannot_self_certify(self):
        def edit(items):
            info, raw = items[0];manifest = json.loads(raw);manifest["build_host"]["platform"] = "forged"
            items[0] = info, json.dumps(manifest).encode()
        self.rewrite(edit)
        with self.assertRaisesRegex(ValueError, "preparation job digest"):self.restore()
        self.assertFalse(self.root.exists())

    def test_tampered_library_header_binary_and_record_rejected(self):
        original = self.archive.read_bytes()
        for name in ("build/lib/liboqs.a", "build/include/oqs/header.h", "build/tests/kat_kem", "artifact.json", "source/pinned.c"):
            with self.subTest(name=name):
                self.archive.write_bytes(original)
                def edit(items):
                    for i, (info, raw) in enumerate(items):
                        if info.name == "tree/" + name:items[i] = info, bytes([raw[0] ^ 1]) + raw[1:]
                self.rewrite(edit)
                # Even when supplied this modified archive's digest, the complete
                # original inventory detects altered bytes after extraction.
                with self.assertRaisesRegex(ValueError, "inventory differs"):
                    self.restore(expected_sha256=workflow.sha(self.archive))
                shutil.rmtree(self.root)

    def test_wrong_source_run_attempt_and_producer_rejected_before_extraction(self):
        for field in ("commit", "run_id", "run_attempt", "producer_sha256"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "source/run/ABI"):
                self.restore(source={**self.source, field: "wrong"})
        self.assertFalse(self.root.exists())

    def test_wrong_compiler_target_headers_or_absolute_path_rejected(self):
        for field in self.abi:
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "source/run/ABI"):
                self.restore(abi={**self.abi, field: "wrong"})
        with self.assertRaisesRegex(ValueError, "absolute path"):
            self.restore(base=self.base / "relocated")

    def test_missing_archive_and_missing_digest_fail(self):
        with self.assertRaises(FileNotFoundError):self.restore(archive_path=self.base / "absent")
        with self.assertRaises(ValueError):self.restore(expected_sha256=None)

    def test_existing_destination_is_never_overwritten(self):
        self.root.mkdir()
        (self.root / "precious").write_text("keep")
        with self.assertRaisesRegex(ValueError, "must be new"):self.restore()
        self.assertEqual((self.root / "precious").read_text(), "keep")

    def test_duplicate_archive_member_or_unexpected_file_rejected(self):
        original = self.archive.read_bytes()
        for duplicate in (True, False):
            self.archive.write_bytes(original)
            def edit(items):
                if duplicate:items.append(copy.copy(items[0]))
                else:
                    info = tarfile.TarInfo("tree/extra");items.append((info, b"unexpected"))
            self.rewrite(edit)
            with self.assertRaises(ValueError):self.restore(expected_sha256=workflow.sha(self.archive))
            self.assertFalse(self.root.exists())

    def test_duplicate_manifest_path_rejected(self):
        def edit(items):
            info, raw = items[0];manifest = json.loads(raw);manifest["inventory"].append(manifest["inventory"][0])
            items[0] = info, json.dumps(manifest).encode()
        self.rewrite(edit)
        with self.assertRaisesRegex(ValueError, "manifest and archive disagree"):
            self.restore(expected_sha256=workflow.sha(self.archive))

    def test_traversal_absolute_link_and_hardlink_rejected(self):
        original = self.archive.read_bytes()
        for attack in ("traversal", "absolute", "hardlink"):
            self.archive.write_bytes(original)
            def edit(items):
                info, raw = items[0];manifest = json.loads(raw)
                member = tarfile.TarInfo("tree/../../escaped" if attack == "traversal" else "tree/evil")
                if attack == "traversal":member.size = 1;row = {"kind": "file", "size": 1, "sha256": "a" * 64}
                else:
                    member.type = tarfile.SYMTYPE if attack == "absolute" else tarfile.LNKTYPE
                    member.linkname = "/tmp/escaped";row = {"kind": "symlink", "target": member.linkname}
                manifest["inventory"].append({"path": member.name[5:], "mode": member.mode, **row})
                items[0] = info, json.dumps(manifest).encode();items.append((member, b"x" if attack == "traversal" else None))
            self.rewrite(edit)
            with self.assertRaises(ValueError):self.restore(expected_sha256=workflow.sha(self.archive))
            self.assertFalse(self.root.exists())

    def test_recipe_or_builder_change_rejected(self):
        with patch.object(shared, "RECIPES", {**shared.RECIPES, "liboqs": {**shared.RECIPES["liboqs"], "archive_sha256": "c" * 64}}):
            with self.assertRaises(ValueError):self.restore()

    def test_host_specific_target_and_compiler_overrides_rejected(self):
        root, _ = self.restore()
        (root / "build/CMakeCache.txt").write_text('OQS_OPT_TARGET:STRING=auto\nOQS_DIST_BUILD:BOOL=OFF\n')
        with self.assertRaisesRegex(ValueError, "generic CPU"):
            shared.validate_record(root, "liboqs")
        with patch.object(shared.platform, "system", return_value="Linux"),\
                patch.object(shared.platform, "machine", return_value="x86_64"),\
                patch.dict(os.environ, {"CFLAGS": "-march=native"}):
            with self.assertRaisesRegex(ValueError, "environment overrides"):shared.compatibility()

    def test_failed_preparation_has_no_success_output_and_retains_failure(self):
        output = self.base / "preparation";github_output = self.base / "github-output"
        with patch.object(sys, "argv", ["prepare", "--matrix", '{"include":[]}', "--output", str(output)]),\
                patch.object(prepare.shared, "identity", side_effect=ValueError("bad source")),\
                patch.dict(os.environ, {"GITHUB_OUTPUT": str(github_output)}):
            with self.assertRaises(ValueError):prepare.main()
        self.assertEqual(json.loads((output / "preparation-status.json").read_text())["status"], "failed")
        self.assertEqual(json.loads((output / "preparation-timings.json").read_text())["phases"][0]["status"], "failed")
        self.assertFalse(github_output.exists())

    def test_library_requirement_follows_selected_backend(self):
        self.assertEqual(shared.required("sntrup", "native"), "openssl")
        self.assertEqual(shared.required("sntrup", "oqs"), "liboqs")
        self.assertIsNone(shared.required("self-contained", "native"))

    def test_sharing_counts_consumers_per_dependency_not_total_jobs(self):
        single = {"scheme": "dhkem-x25519", "release": "1", "configurations": "keep exact choice"}
        oqs = {"scheme": "sntrup", "release": "1"}
        native = {"scheme": "sntrup", "release": "3"}
        self.assertEqual(shared.selections([single])[0]["shared_dependency"], "")
        self.assertEqual([row["shared_dependency"] for row in shared.selections([single, oqs])], ["", ""])
        mixed = shared.selections([single, oqs, native])
        self.assertEqual([row["shared_dependency"] for row in mixed], ["openssl", "", "openssl"])
        self.assertEqual(mixed[0]["configurations"], single["configurations"])
        self.assertNotIn("shared_dependency", single)
        self.assertEqual(prepare.required({"include": mixed}), ["openssl"])
        forged = [{**oqs, "shared_dependency": "liboqs"}]
        self.assertEqual(prepare.required({"include": forged}), [])

    def test_requested_shared_failure_never_falls_back_to_local_build(self):
        consumer = self.base / "failed-consumer"
        with patch.object(evaluate, "ROOT", consumer),\
                patch.object(evaluate.shared_dependencies, "identity", return_value=self.source),\
                patch.object(evaluate.shared_dependencies, "compatibility", return_value=self.abi),\
                patch.object(evaluate.shared_dependencies, "destination", return_value=self.destination),\
                patch.object(evaluate.shared_dependencies, "restore", side_effect=ValueError("wrong attempt")),\
                patch.object(evaluate.subprocess, "run") as run,\
                patch.object(evaluate.workflow, "evaluate") as collect,\
                patch.object(sys, "argv", ["evaluate", "--scheme", "dhkem-x25519", "--release", "1", "--configurations", "", "--shared-dependencies", str(self.base)]):
            with self.assertRaisesRegex(ValueError, "wrong attempt"):evaluate.main()
            run.assert_not_called();collect.assert_not_called()
        timings=json.loads((consumer / ".local/dispatch-dependencies/preparation-timings.json").read_text())
        self.assertEqual(timings["phases"][-1]["status"], "failed")

    def test_each_consumer_runs_fresh_kats_and_derived_builds(self):
        for index, fail_kat in enumerate((False, False, True)):
            consumer = self.base / ("consumer" + str(index));commands = []
            def run(args, **kwargs):
                commands.append(args)
                if Path(args[1]).name == "check_liboqs.py":
                    Path(args[-1]).write_text('{"actual":"this consumer"}')
                    if fail_kat:raise subprocess.CalledProcessError(1, args)
            with patch.object(evaluate, "ROOT", consumer),\
                    patch.object(evaluate.shared_dependencies, "identity", return_value=self.source),\
                    patch.object(evaluate.shared_dependencies, "compatibility", return_value=self.abi),\
                    patch.object(evaluate.shared_dependencies, "destination", return_value=self.destination),\
                    patch.object(evaluate.shared_dependencies, "restore", return_value=(self.root, {"test": "manifest"})),\
                    patch.object(evaluate.subprocess, "run", side_effect=run),\
                    patch.object(evaluate.workflow, "evaluate", return_value={"status": "complete"}) as collect,\
                    patch.dict(os.environ, {"SHARED_LIBOQS_SHA256": self.digest}),\
                    patch.object(sys, "argv", ["evaluate", "--scheme", "frodokem", "--release", "anchor-research-v3", "--configurations", "", "--shared-dependencies", str(self.base)]),\
                    patch("builtins.print"):
                if fail_kat:
                    with self.assertRaises(subprocess.CalledProcessError):evaluate.main()
                    collect.assert_not_called()
                else:
                    evaluate.main()
                    self.assertEqual(collect.call_args.kwargs["memory_mode"], "full")
                    support = collect.call_args.kwargs["supporting_evidence"]
                    self.assertEqual(set(support), {"library-kats.json", "shared-dependency.json", "preparation-timings.json"})
                    derived = [args for args in commands if Path(args[1]).name == "build_frodo_research.py"]
                    self.assertGreater(len(derived), 1)
                    self.assertEqual(len(derived), len(set(args[args.index("--configuration") + 1] for args in derived)))
            self.assertEqual(sum(Path(args[1]).name == "check_liboqs.py" for args in commands), 1)
            self.assertFalse(any(Path(args[1]).name in ("build_liboqs.py", "build_openssl.py") for args in commands))


if __name__ == "__main__":unittest.main()
