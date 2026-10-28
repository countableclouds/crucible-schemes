"""Controlled plumbing/fault tests; never the Stage 48/49 experimental schedule."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT/"diagnostics/rsa-keygen-v1"
sys.path.insert(0, str(HERE))
import diagnose as d
from instrument import instrument


class RSADiagnosticTests(unittest.TestCase):
    def event(self, **changes):
        return {"ce_status": 4, "reason": "deadline", "candidates": 0, "pairs": 1,
                "public_bytes": 0, "private_bytes": 0, **changes}

    def fixture(self, root):
        # Invented non-executable artifacts. No benchmark is run by these tests.
        declared = d.plan(); (root/"plan.json").write_bytes(d.canonical(declared))
        contents = {"driver.c": (HERE/"driver.c").read_bytes(),
            "adapter.c": instrument((ROOT/"implementations/rsa_research_adapter.c").read_bytes()),
            "ce_kem.h": (ROOT/"evaluation/kemkit/ce_kem.h").read_bytes(),
            "config_table.h": d.config_header(declared), "rsa-diagnostic": b"NOT AN EXECUTABLE: UNIT FIXTURE",
            "dependency.json": d.canonical({"source_archive_sha256": d.OPENSSL_SHA, "library_sha256": "a"*64})}
        for name, raw in contents.items(): (root/name).write_bytes(raw)
        build = {"status": "complete", "binary_sha256": d.sha(contents["rsa-diagnostic"]),
            "dependency_sha256": d.sha(contents["dependency.json"]), "library_sha256": "a"*64,
            "flags": d.FLAGS, "compiler": "fixture only, no compile", "compiled_inputs":
            {name: d.sha(contents[name]) for name in ("adapter.c", "driver.c", "ce_kem.h", "config_table.h")}}
        attempts = []
        for i, case in enumerate(d.schedule()):
            trace = None
            if case["mode"] == "massif":
                path = root/f"attempt-{i}.massif"; path.write_bytes(b"inert fixture, no measurement")
                trace = d.artifact(path)
            attempts.append({**case, "outcome": "adapter-error", "exit_code": 0, "process_wall_ns": 5_000_000_000,
                             "readout": self.event(), "trace": trace})
        return {"format": "crucible-rsa-diagnostic-v1", "plan": declared, "build": build,
                "instrument": {"version": "fixture", "sha256": "b"*64, "os": "Linux", "architecture": "fixture"},
                "attempts": attempts}

    def save(self, root, document):
        (root/"receipt.json").write_bytes(d.canonical(d.hashed(document)))

    def test_exact_overlay_rejects_changed_source_and_preserves_other_operations(self):
        original = (ROOT/"implementations/rsa_research_adapter.c").read_bytes()
        generated = instrument(original)
        with self.assertRaises(ValueError): instrument(original+b"\n")
        self.assertEqual(original.split(b'int rsa_encapsulate_fixed(',1)[1], generated.split(b'int rsa_encapsulate_fixed(',1)[1])
        for literal in (b'Budget budget = {131072, start + 5.0}', b'pair < 64'):
            self.assertEqual(generated.count(literal),1)
        self.assertEqual(original.count(b'monotonic_seconds()'), generated.count(b'monotonic_seconds()'))

    def test_allowlisted_output_rejects_secrets_malformed_counts_and_inferred_causes(self):
        sizes = d.plan()["configurations"][d.CONFIGS[0]]["sizes"]
        self.assertEqual(d.readout(d.canonical(self.event()), sizes), self.event())
        invalid = [self.event(secret="never retained"), self.event(reason="RNG guessed from runtime"),
            self.event(ce_status=0), self.event(candidates=True), self.event(candidates=-1),
            self.event(candidates=131073), self.event(pairs=65), self.event(public_bytes=1),
            self.event(reason="candidate-limit"), self.event(reason="pair-limit"),
            self.event(reason="success", ce_status=0), self.event(ce_status=4.0)]
        for event in invalid:
            with self.subTest(event=event), self.assertRaises(ValueError): d.readout(d.canonical(event), sizes)
        for raw in (b'{}'*1025, b'{"ce_status":4,"ce_status":4}', b'{"ce_status":NaN}'):
            with self.assertRaises(ValueError): d.readout(raw,sizes)

    def test_full_fixed_schedule_passes_but_missing_reordered_and_changed_receipts_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); document=self.fixture(root); self.save(root,document)
            self.assertEqual(d.audit(root)["attempts"],8)
            changes = [lambda x:x["attempts"].pop(),
                lambda x:x["attempts"].reverse(),
                lambda x:x["attempts"][0].update(trial=1),
                lambda x:x["attempts"][0].update(configuration="a"*64),
                lambda x:x["attempts"][0].update(exit_code=True),
                lambda x:x["plan"]["bounds"].update(seconds=10),
                lambda x:x["plan"]["source"].update(commit="a"*40),
                lambda x:x["build"]["flags"].append("-DTEST_MODE"),
                lambda x:x["build"]["compiled_inputs"].update({"adapter.c":"a"*64}),
                lambda x:x["attempts"][2]["trace"].update(path="../escape")]
            for change in changes:
                broken=deepcopy(document); change(broken); self.save(root,broken)
                with self.assertRaises(ValueError):d.audit(root)

    def test_no_process_failure_is_falsely_attributed_to_the_adapter(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); document=self.fixture(root)
            for outcome,code in (("timeout",None),("launch-error",None),("signal",-9),
                    ("process-error",70),("invalid-readout",0)):
                changed=deepcopy(document); changed["attempts"][0].update(outcome=outcome,exit_code=code,readout=None)
                self.save(root,changed); d.audit(root)
                changed["attempts"][0]["readout"]=self.event();self.save(root,changed)
                with self.assertRaises(ValueError):d.audit(root)

    def test_build_failure_retains_all_eight_unrun_positions(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); document=self.fixture(root)
            document["build"].update(status="failed",binary_sha256=None,dependency_sha256=None,library_sha256=None,compiled_inputs={})
            for row in document["attempts"]:row.update(outcome="not-run",exit_code=None,process_wall_ns=None,readout=None,trace=None)
            self.save(root,document); self.assertEqual(d.audit(root)["adapter_successes"],0)
            document["attempts"][0]["outcome"]="timeout";self.save(root,document)
            with self.assertRaises(ValueError):d.audit(root)

    def test_retained_artifact_tampering_is_rejected(self):
        for name in ("rsa-diagnostic","dependency.json","driver.c","adapter.c","ce_kem.h","config_table.h","attempt-2.massif","plan.json"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root=Path(directory); document=self.fixture(root); self.save(root,document)
                (root/name).write_bytes(b"changed")
                with self.assertRaises(ValueError):d.audit(root)

    def test_controller_runs_fixed_schedule_once_and_discards_invalid_stdout(self):
        for build_fails in (False, True):
            with self.subTest(build_fails=build_fails), tempfile.TemporaryDirectory() as directory:
                root=Path(directory);out=root/'output';inc=root/'include';inc.mkdir()
                library=root/'libcrypto.a';library.write_bytes(b'inert unit fixture library')
                dep=root/'artifact.json';dep.write_bytes(d.canonical({'source_archive_sha256':d.OPENSSL_SHA,
                    'library':str(library),'library_sha256':d.sha(library.read_bytes()),'includes':[str(inc)]}))
                tool=root/'valgrind';tool.write_bytes(b'inert unit fixture tool')
                calls=[]
                def output(command,**kwargs):
                    if command[:2]==['git','status']:return b''
                    if command[:2]==['git','rev-parse']:return ('a' if command[-1]=='HEAD' else 'b')*40
                    return 'unit-fixture-only\n'
                def process(command,**kwargs):
                    if command[0]=='cc':
                        self.assertEqual(kwargs['env'],d.ENV)
                        self.assertNotIn('-DDIAGNOSTIC_TEST',command)
                        if build_fails:raise subprocess.CalledProcessError(1,command)
                        (out/'rsa-diagnostic').write_bytes(b'inert unit fixture binary')
                        (out/'headers.d').write_text('object: '+' '.join(str(out/n) for n in ('driver.c','adapter.c','ce_kem.h','config_table.h'))+'\n')
                        return subprocess.CompletedProcess(command,0)
                    index=len(calls);case=d.schedule()[index];calls.append(command)
                    self.assertEqual(command[-1],case['configuration'])
                    self.assertEqual(kwargs['timeout'],180)
                    self.assertEqual(kwargs['env'],d.ENV)
                    if case['mode']=='massif':
                        self.assertEqual(command[1:1+len(d.plan()['massif_options'])],d.plan()['massif_options'])
                        (out/f'attempt-{index}.massif').write_bytes(b'inert trace fixture')
                    if index==2:raise subprocess.TimeoutExpired(command,180)
                    if index==3:return subprocess.CompletedProcess(command,-9)
                    if index==4:raise OSError('unit launch failure')
                    if index==5:
                        kwargs['stdout'].write(b'{"private_key":"fictional secret must be discarded"}')
                        return subprocess.CompletedProcess(command,0)
                    if index==6:return subprocess.CompletedProcess(command,70)
                    event=self.event()
                    if index==0:
                        sizes=d.plan()['configurations'][case['configuration']]['sizes']
                        event=self.event(ce_status=0,reason='success',candidates=10,public_bytes=sizes['public_key'],private_bytes=sizes['private_key'])
                    if index==7:event=self.event(ce_status=2,reason='capacity',pairs=0)
                    kwargs['stdout'].write(d.canonical(event));return subprocess.CompletedProcess(command,0)
                with patch.object(d.platform,'system',return_value='Linux'),patch.object(d.platform,'machine',return_value='fixture'),\
                        patch.object(d.shutil,'which',return_value=str(tool)),patch.object(d.subprocess,'check_output',side_effect=output),\
                        patch.object(d.subprocess,'run',side_effect=process):
                    result=d.run(dep,out)
                    self.assertEqual(result['attempts'],8)
                    self.assertEqual(len(calls),0 if build_fails else 8)
                    receipt=(out/'receipt.json').read_bytes()
                    self.assertNotIn(b'fictional secret',receipt)
                    rows=d.read_json(receipt)['attempts']
                    self.assertEqual([x['outcome'] for x in rows],['not-run']*8 if build_fails else
                        ['success','adapter-error','timeout','signal','launch-error','invalid-readout','process-error','adapter-error'])

    def test_controlled_native_faults_match_original_and_diagnostic_without_running_schedule(self):
        library = next((p for p in (Path('/opt/homebrew/opt/openssl@3/lib/libcrypto.a'),
            Path('/usr/local/opt/openssl@3/lib/libcrypto.a'),Path('/usr/lib/x86_64-linux-gnu/libcrypto.a'),
            Path('/usr/lib/aarch64-linux-gnu/libcrypto.a')) if p.is_file()),None)
        if not library or not shutil.which('cc'):self.skipTest('Controlled C tests require local OpenSSL development files and cc')
        includes=[library.parent.parent/'include'] if str(library).startswith(('/opt/','/usr/local/')) else [Path('/usr/include')]
        original=(ROOT/'implementations/rsa_research_adapter.c').read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);shutil.copyfile(ROOT/'evaluation/kemkit/ce_kem.h',root/'ce_kem.h')
            shutil.copyfile(HERE/'test_faults.c',root/'test_faults.c')
            for diagnostic in (False,True):
                (root/'adapter.c').write_bytes(instrument(original) if diagnostic else original)
                executable=root/('diagnostic-unit' if diagnostic else 'original-unit')
                command=['cc',*d.FLAGS,*(['-DDIAGNOSTIC_TEST'] if diagnostic else []),
                    *[v for p in includes for v in ('-I',str(p))],str(root/'test_faults.c'),str(library),'-o',str(executable)]
                subprocess.run(command,capture_output=True,check=True,timeout=30)
                result=subprocess.run([executable],capture_output=True,text=True,check=True,timeout=30)
                self.assertEqual(result.stdout.strip(),'controlled branch and small-key exchange checks passed')
            # Compile the real driver/configurations, but NEVER execute it here.
            shutil.copyfile(HERE/'driver.c',root/'driver.c');(root/'config_table.h').write_bytes(d.config_header(d.plan()))
            subprocess.run(['cc',*d.FLAGS,*[v for p in includes for v in ('-I',str(p))],
                str(root/'driver.c'),str(library),'-o',str(root/'unexecuted-experiment-driver')],capture_output=True,check=True,timeout=30)


if __name__=='__main__':unittest.main()
