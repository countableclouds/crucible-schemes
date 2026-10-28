"""Dispatch retains the real check output, not an invented successful receipt."""
import importlib.util
import io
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


if __name__=="__main__":unittest.main()
