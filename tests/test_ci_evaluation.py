"""Dispatch retains the real check output, not an invented successful receipt."""
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from crucible_schemes import catalogue as c

spec=importlib.util.spec_from_file_location("ci_evaluation",c.ROOT/"scripts/evaluate_on_ci.py")
cli=importlib.util.module_from_spec(spec);spec.loader.exec_module(cli)


class CIEvaluationTests(unittest.TestCase):
    def run_dispatch(self,root,kind,*,fail=False):
        # Dependency builds/downloads are plumbing stubs. The retained bytes
        # come from an actual archived receipt, not this test's KAT execution.
        raw=(c.ROOT/"evidence/liboqs-library-kats-v1.json").read_bytes()
        def command(args,**kwargs):
            if Path(args[1]).name=="check_liboqs.py":
                if fail:raise subprocess.CalledProcessError(1,args)
                Path(args[-1]).write_bytes(raw)
        with patch.object(cli,"ROOT",root),patch.object(cli.c,"construction",return_value={"scheme":"fixture"}),\
                patch.object(cli.workflow,"choose",return_value=([{"id":"configuration"}],{})),\
                patch.object(cli.implementations,"select",return_value={"id":"fixture","backend":{"kind":kind}}),\
                patch.object(cli.urllib.request,"urlopen",return_value=io.BytesIO(b"unused download fixture")),\
                patch.object(cli.subprocess,"run",side_effect=command),\
                patch.object(cli.workflow,"evaluate",return_value={"status":"complete"}) as evaluate,\
                patch.object(sys,"argv",["evaluate_on_ci.py","--scheme","fixture","--output",str(root/"evaluation")]),\
                patch("builtins.print"):
            if fail:
                with self.assertRaises(subprocess.CalledProcessError):cli.main()
                evaluate.assert_not_called()
                return
            cli.main()
            support=evaluate.call_args.kwargs["supporting_evidence"]
            self.assertEqual(set(support),{"library-kats.json"} if kind=="oqs" else set())
            if support:self.assertEqual(support["library-kats.json"].read_bytes(),raw)

    def test_liboqs_dispatch_passes_the_original_receipt_to_evaluation(self):
        with tempfile.TemporaryDirectory() as directory:self.run_dispatch(Path(directory),"oqs")

    def test_other_dispatches_do_not_manufacture_a_kat_receipt(self):
        with tempfile.TemporaryDirectory() as directory:self.run_dispatch(Path(directory),"native")

    def test_failed_upstream_check_never_starts_measurement(self):
        with tempfile.TemporaryDirectory() as directory:self.run_dispatch(Path(directory),"oqs",fail=True)

    def run_sntrup_dispatch(self,root,release,expected_kind,expected_scripts,dependency):
        # Resolve the actual release, implementation and complete stage route.
        # Only network/build/measurement execution is stubbed: this checks which
        # recipe and exact per-configuration artifact the real dispatcher uses.
        definition=c.construction("sntrup",release)
        snapshot=cli.implementations.select(definition,None)
        rows,_=cli.workflow.choose(definition)
        self.assertEqual(snapshot["backend"]["kind"],expected_kind)
        raw=(c.ROOT/"evidence/liboqs-library-kats-v1.json").read_bytes()
        commands=[]
        def command(args,**kwargs):
            commands.append(args)
            if Path(args[1]).name=="check_liboqs.py":Path(args[-1]).write_bytes(raw)
        with patch.object(cli,"ROOT",root),\
                patch.object(cli.urllib.request,"urlopen",side_effect=lambda *a,**k:io.BytesIO(b"unused download fixture")),\
                patch.object(cli.subprocess,"run",side_effect=command),\
                patch.object(cli.workflow,"evaluate",return_value={"status":"complete"}) as evaluate,\
                patch.object(sys,"argv",["evaluate_on_ci.py","--scheme","sntrup","--release",release,
                    "--configurations","","--output",str(root/"evaluation")]),patch("builtins.print"):
            cli.main()
        self.assertEqual([Path(args[1]).name for args in commands],expected_scripts)
        options=evaluate.call_args.kwargs
        self.assertEqual(evaluate.call_args.args,("sntrup",root/"evaluation"))
        self.assertEqual(options["release"],release)
        self.assertEqual(options["implementation"],snapshot["id"])
        self.assertIsNone(options["configurations"])
        self.assertEqual(options["memory_mode"],"full")
        cache=root/".local/dispatch-dependencies"
        self.assertEqual(json.loads(options["dependency_map"].read_text()),
            {row["id"]:str(cache/dependency/"artifact.json") for row in rows})
        support=options["supporting_evidence"]
        if expected_kind=="oqs":
            self.assertEqual(set(support),{"library-kats.json"})
            self.assertEqual(support["library-kats.json"].read_bytes(),raw)
            self.assertFalse((cache/"openssl.tar.gz").exists())
            self.assertFalse((cache/"ntruprime.tar.gz").exists())
        else:
            self.assertEqual(support,{})
            self.assertFalse((cache/"liboqs.tar.gz").exists())
            builder=commands[-1]
            self.assertEqual(builder[builder.index("--dependency")+1],str(cache/"openssl/artifact.json"))

    def test_standard_sntrup_preserves_liboqs_dependency_and_kat_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            self.run_sntrup_dispatch(Path(directory),"1","oqs",["build_liboqs.py","check_liboqs.py"],"oqs")

    def test_research_sntrup_preserves_native_ntruprime_recipe(self):
        with tempfile.TemporaryDirectory() as directory:
            self.run_sntrup_dispatch(Path(directory),"3","native",["build_openssl.py","build_sntrup_research.py"],"sntrup")


if __name__=="__main__":unittest.main()
