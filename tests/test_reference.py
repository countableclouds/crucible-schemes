from contextlib import nullcontext
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from crucible_schemes import catalogue as c, reference as r, workflow
import test_workflow as fixtures


class ReferenceTests(unittest.TestCase):
    def setUp(self):
        fixtures.WorkflowTests.setUp(self)
        self.patches.enter_context(patch.object(r,"durable",side_effect=lambda p:Path(p).resolve()))
        self.patches.enter_context(patch.object(r,"pinned",side_effect=lambda cpu:nullcontext()))
        from crucible_schemes.native_v3 import native
        host=native.host()
        environment,_=r.projection.comparison_environment(host)
        environment.pop('memory',None)
        self.identity={"environment":environment,"tools":{"cc":"fixture-v1"},
                       "memory_topology":{"block_size_bytes":134217728,"blocks":[{"block":"memory0","state":"online"}]}}
        usable=r.projection.usable_ram_bytes(host["memory"]) if "memory" in host else 4*1024**3
        self.observations={"captured_utc":"2026-12-01T00:00:00Z","load_average":[0,0,0],"usable_ram_bytes":usable}
        self.capture=self.patches.enter_context(patch.object(r,"capture",side_effect=lambda:(copy.deepcopy(self.identity),copy.deepcopy(self.observations))))
        self.profile=self.root/"reference.json"
        r.initialize(self.profile,"test-worker-v1",{"cpu":"test-only"})
        self.store=self.root/"store"

    tearDown=fixtures.WorkflowTests.tearDown

    def evaluate(self,name,parameters=None,**kwargs):
        return r.evaluate("workflow-fixture",self.root/name,store=self.store,profile_path=self.profile,
                          parameters=parameters,memory_mode="rss",**kwargs)

    def test_actual_native_measurement_is_reused_without_execution_and_original_dates_survive(self):
        first=self.evaluate("first")
        batch=c.read(self.root/"first/batch.json")
        selected=batch["entries"][0]
        original=next((self.store/"measurements").rglob("receipt.json.gz"))
        original_bytes=original.read_bytes()
        self.observations["captured_utc"]="2026-12-02T00:00:00Z"
        with patch.object(workflow.benchmark,"run",side_effect=AssertionError("Cache hit executed scheme code")):
            second=self.evaluate("second")
        self.assertEqual((first["measured"],first["reused"]),(1,0))
        self.assertEqual((second["measured"],second["reused"]),(0,1))
        entry=c.read(self.root/"second/batch.json")["entries"][0]
        self.assertEqual(entry["history"],selected["history"])
        self.assertEqual(original.read_bytes(),original_bytes)
        data=c.read(self.root/"second/resources.json")
        evidence=data["configurations"][0]["native_evidence"][0]
        self.assertEqual(evidence["computation"]["encapsulate"]["duration_ns"]["n"],100)
        self.assertEqual(evidence["profile"]["platform_context"]["declaration"]["reference_profile"]["sha256"],first["profile_sha256"])

    def test_added_selection_measures_only_missing_tuple(self):
        self.evaluate("initial",parameters=[{"n":2},{"n":3}])
        original=workflow.benchmark.run
        with patch.object(workflow.benchmark,"run",wraps=original) as measure:
            result=self.evaluate("extended",parameters=[{"n":3},{"n":4}])
        self.assertEqual(measure.call_count,1)
        self.assertEqual((result["measured"],result["reused"]),(1,1))
        data=c.read(self.root/"extended/resources.json")
        self.assertEqual(sorted(x["parameters"]["n"] for x in data["configurations"]),[3,4])

    def test_drift_fails_before_creating_output_or_running(self):
        self.identity["tools"]["cc"]="fixture-v2"
        with patch.object(workflow,"evaluate",side_effect=AssertionError("Ran on wrong machine")):
            with self.assertRaisesRegex(ValueError,"Reference machine drift: tools"):
                self.evaluate("drift")
        self.assertFalse((self.root/"drift").exists())

    def test_drift_during_measurement_is_not_accepted_for_reuse(self):
        original=workflow.evaluate
        def change(*args,**kwargs):
            result=original(*args,**kwargs);self.identity["tools"]["cc"]="fixture-v2";return result
        with patch.object(workflow,"evaluate",side_effect=change):
            with self.assertRaisesRegex(ValueError,"drift"):
                self.evaluate("drift")
        index=c.read(next((self.store/"measurements").glob("*/index.json")))
        self.assertEqual(index["attempts"][0]["status"],"failed")

    def test_profile_cannot_be_silently_replaced_or_modified(self):
        with self.assertRaises(FileExistsError):r.initialize(self.profile,"test-worker-v1",{"cpu":"test"})
        changed=c.read(self.profile);changed["cpu"]=1;self.profile.write_text(json.dumps(changed))
        with self.assertRaisesRegex(ValueError,"identity mismatch"):r.load_profile(self.profile)

    def test_boot_reserved_page_variation_is_observed_but_real_memory_change_fails(self):
        profile=r.load_profile(self.profile)
        self.observations["usable_ram_bytes"]-=4096
        self.assertEqual(r.check(profile)["usable_ram_bytes"],self.observations["usable_ram_bytes"])
        self.observations["usable_ram_bytes"]-=2*1024*1024
        with self.assertRaisesRegex(ValueError,"usable RAM changed"):r.check(profile)
        self.observations["usable_ram_bytes"]+=2*1024*1024
        self.identity["memory_topology"]["blocks"].append({"block":"memory1","state":"online"})
        with self.assertRaisesRegex(ValueError,"memory_topology"):r.check(profile)

    def test_only_bound_reference_memory_observations_can_be_normalized(self):
        profile=r.load_profile(self.profile)
        value=profile["memory"]["baseline_usable_ram_bytes"]//1024
        a={"os":"Linux","memory":f"MemTotal: {value} kB"}
        b={"os":"Linux","memory":f"MemTotal: {value-4} kB"}
        self.assertNotEqual(r.projection.comparison_environment(a)[0],r.projection.comparison_environment(b)[0])
        self.assertEqual(r.projection.comparison_environment(a,profile)[0],r.projection.comparison_environment(b,profile)[0])
        self.assertEqual(r.projection.comparison_environment(b,profile)[1]["usable_ram_bytes"],(value-4)*1024)
        with self.assertRaisesRegex(ValueError,"usable RAM changed"):
            r.projection.comparison_environment({"os":"Linux","memory":f"MemTotal: {value-2048} kB"},profile)

    def test_interruption_blocks_implicit_retry_and_preserves_attempt_history(self):
        with patch.object(workflow,"evaluate",side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):self.evaluate("interrupted")
        with patch.object(workflow,"evaluate",side_effect=AssertionError("Retried without reason")):
            with self.assertRaisesRegex(ValueError,"earlier attempt"):
                self.evaluate("blocked")
        result=self.evaluate("deliberate",rerun_reason="Resume after controlled interruption test")
        self.assertEqual(result["measured"],1)
        history=c.read(self.root/"deliberate/batch.json")["entries"][0]["history"]
        self.assertEqual([x["status"] for x in history],["interrupted","complete-with-unavailable"])

    def test_deliberate_repeat_retains_both_runs_without_fastest_selection(self):
        self.evaluate("original")
        self.evaluate("repeat",rerun_reason="Independent later observation")
        result=self.evaluate("reuse-repeat")
        self.assertEqual(result["reused"],1)
        entry=c.read(self.root/"reuse-repeat/batch.json")["entries"][0]
        self.assertEqual(entry["selected_attempt"],2)
        self.assertEqual(len(entry["history"]),2)

    def test_serial_lock_prevents_competing_collectors(self):
        with r.serial(self.store):
            with self.assertRaisesRegex(ValueError,"Another reference operation"):
                with r.serial(self.store):self.fail("Acquired overlapping reference lock")
        with r.serial(self.store):pass

    def test_modified_producer_forces_new_measurement(self):
        self.evaluate("first")
        producers=r.producer_inputs()+[{"path":"test-only","sha256":"f"*64}]
        with patch.object(r,"producer_inputs",return_value=producers):
            result=self.evaluate("changed")
        self.assertEqual((result["measured"],result["reused"]),(1,0))

    def test_corrupt_stored_samples_block_reuse_without_silent_rerun(self):
        self.evaluate("first")
        original=next((self.store/"measurements").rglob("receipt.json.gz"))
        original.write_bytes(b"tampered")
        with patch.object(workflow.benchmark,"run",side_effect=AssertionError("Retried corrupt evidence")):
            with self.assertRaisesRegex(ValueError,"inventory mismatch"):
                self.evaluate("corrupt")

    def test_dependencies_are_copied_with_original_provenance_and_changed_headers_change_identity(self):
        dep=self.root/"source-dependency";dep.mkdir();(dep/"headers").mkdir()
        (dep/"headers/api.h").write_text("/* fixture header */")
        (dep/"lib.a").write_bytes(b"INSECURE non-executable fixture")
        value={"library":str(dep/"lib.a"),"include":str(dep/"headers"),"library_sha256":r.sha(dep/"lib.a"),"commands":[["original",str(dep)]]}
        (dep/"artifact.json").write_text(json.dumps(value))
        result=r.freeze_dependency(dep/"artifact.json",self.store)
        retained=c.read(result["artifact"])
        self.assertEqual(retained["commands"],value["commands"])
        self.assertEqual(c.read(Path(result["artifact"]).parent/"origin.json"),value)
        self.assertTrue(Path(retained["library"]).is_relative_to(self.store.resolve()))
        row=self.definition["configurations"][0]
        first=r.dependency_identity(result["artifact"],row,{})
        Path(retained["include"],"api.h").write_text("/* changed header */")
        self.assertNotEqual(first,r.dependency_identity(result["artifact"],row,{}))
        with self.assertRaisesRegex(ValueError,"inventory mismatch"):
            r.freeze_dependency(dep/"artifact.json",self.store)

    def test_empty_reason_is_not_a_retry(self):
        with self.assertRaisesRegex(ValueError,"nonempty reason"):
            self.evaluate("empty",rerun_reason="  ")

    def test_report_rebuild_requires_neither_machine_nor_scheme_execution(self):
        self.evaluate("first",parameters=[{"n":2},{"n":3}])
        with patch.object(r,"capture",side_effect=AssertionError("Offline reporting checked live hardware")), \
                patch.object(workflow.benchmark,"run",side_effect=AssertionError("Reporting executed scheme")):
            rebuilt=r.rebuild(self.root/"first",self.root/"report")
        self.assertEqual(rebuilt["status"],"complete")
        self.assertEqual(rebuilt["measurements_executed"],0)
        self.assertEqual(rebuilt["original_batch"]["measured"],2)
        self.assertNotIn("measured",rebuilt)
        self.assertEqual((self.root/"first/resources.json").read_bytes(),(self.root/"report/resources.json").read_bytes())
        self.assertEqual((self.root/"first/dashboard.html").read_bytes(),(self.root/"report/dashboard.html").read_bytes())
        self.assertEqual((self.root/"first/measurement-settings.json").read_bytes(),(self.root/"report/measurement-settings.json").read_bytes())
        self.assertEqual((self.root/"first/measurement-settings.html").read_bytes(),(self.root/"report/measurement-settings.html").read_bytes())

    def test_settings_report_retains_exact_machine_build_samples_and_original_receipts(self):
        self.evaluate('settings')
        out=self.root/'settings'
        settings=c.read(out/'measurement-settings.json')
        self.assertEqual(settings['machine_profile'],c.read(self.profile))
        run=settings['runs'][0]
        self.assertEqual(run['native']['sampling'],workflow.SAMPLING)
        self.assertTrue(any('-O3' in command for command in run['native']['build']['commands']))
        self.assertEqual(r.sha(out/run['native']['receipt']),run['native']['receipt_sha256'])
        self.assertEqual(run['native']['environment']['rss_method'],self.identity['environment']['rss_method'])
        self.assertEqual(run['instruments']['massif']['enabled'],False)
        self.assertEqual(run['memory_mode'],'rss')
        self.assertIn('Machine &amp; measurement settings',(out/'dashboard.html').read_text())
        self.assertIn('measurement_settings',c.read(out/'resources.json'))

    def test_resigned_machine_label_cannot_reassign_existing_observations(self):
        from crucible_schemes.reference_reports import measurement_settings
        self.evaluate('original-settings')
        out=self.root/'original-settings';batch=c.read(out/'batch.json')
        batch['profile']['name']='another-computer'
        batch['profile']['sha256']=c.digest({k:v for k,v in batch['profile'].items() if k!='sha256'})
        with self.assertRaisesRegex(ValueError,'frozen collection request'):
            measurement_settings(out,batch)

    def test_resigned_plan_cannot_substitute_sampling_or_implementation(self):
        from crucible_schemes.reference_reports import measurement_settings
        self.evaluate('original-plan')
        out=self.root/'original-plan';batch=c.read(out/'batch.json')
        path=out/batch['entries'][0]['bundle']/'plan.json'
        plan=c.read(path);plan['sampling']['trials']=1
        plan['sha256']=c.digest({k:v for k,v in plan.items() if k!='sha256'})
        path.write_text(json.dumps(plan))
        with self.assertRaisesRegex(ValueError,'executed plan'):
            measurement_settings(out,batch)

    def test_resigned_batch_cannot_relabel_the_actual_receipt_machine(self):
        from crucible_schemes.reference_reports import measurement_settings
        self.evaluate('native-machine')
        out=self.root/'native-machine';batch=c.read(out/'batch.json')
        batch['profile']['machine']['environment']['cpu']='a different processor'
        batch['profile']['sha256']=c.digest({k:v for k,v in batch['profile'].items() if k!='sha256'})
        for wanted,entry in zip(batch['requests'],batch['entries']):
            wanted['profile_sha256']=batch['profile']['sha256']
            wanted['sha256']=c.digest({k:v for k,v in wanted.items() if k!='sha256'})
            entry['request_sha256']=wanted['sha256']
        with self.assertRaisesRegex(ValueError,'different machine or settings'):
            measurement_settings(out,batch)

    def test_partial_native_result_cannot_be_automatically_retried(self):
        from crucible_schemes.native_v3 import native
        with patch.object(native,"build",side_effect=ValueError("Controlled compiler failure")):
            result=self.evaluate("failed")
        self.assertEqual(result["status"],"incomplete")
        self.assertEqual(c.read(self.root/"failed/resources.json")["configurations"][0]["native_evidence"],[])
        with self.assertRaisesRegex(ValueError,"earlier attempt"):
            self.evaluate("blocked")


class DurableLocationTests(unittest.TestCase):
    def test_temporary_paths_are_not_reference_storage(self):
        for path in ("/tmp/reference","/var/tmp/reference"):
            with self.assertRaisesRegex(ValueError,"outside temporary"):
                r.durable(path)


if __name__=="__main__":unittest.main()
