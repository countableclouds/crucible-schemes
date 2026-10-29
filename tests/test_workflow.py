from contextlib import ExitStack
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from crucible_schemes import catalogue as c, implementations as impl, workflow, stack
from crucible_schemes.evidence import json_from
from crucible_schemes.native_v3 import native as native_v3, receipts as receipts_v3
from crucible_schemes.scaffold import create

REPOSITORY=c.ROOT
sys.path.insert(0,str(REPOSITORY/"evaluation"))
from protocolkit import model  # Load the preserved interface before temporary catalogue roots.

FIXTURE='''/* INSECURE byte-copy fixture for workflow integration tests only. */
#include "ce_kem.h"
int ce_open(const ce_config *c,void **s){*s=(void *)c;return CE_OK;}
void ce_close(void *s){(void)s;}
int ce_keygen(void *s,ce_buffer *pk,ce_buffer *sk){
 const ce_config *c=s;size_t n=c->capacities[0];
 if(pk->capacity<n||!sk->capacity)return CE_CAPACITY;
 memset(pk->data,1,n);sk->data[0]=1;pk->length=n;sk->length=1;return CE_OK;
}
int ce_encapsulate(void *s,ce_input pk,ce_buffer *ct,ce_buffer *ss){
 (void)s;if(!pk.length||ct->capacity<pk.length||!ss->capacity)return CE_CAPACITY;
 memset(ct->data,2,pk.length);ss->data[0]=3;ct->length=pk.length;ss->length=1;return CE_OK;
}
int ce_decapsulate(void *s,ce_input sk,ce_input ct,ce_buffer *ss){
 (void)s;if(sk.length!=1||!ct.length||!ss->capacity)return CE_REJECT;
 ss->data[0]=3;ss->length=1;return CE_OK;
}
int ce_self_test(const ce_config *c){(void)c;return CE_UNSUPPORTED;}
'''


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        create("workflow-fixture","INSECURE workflow fixture",self.root)
        self.folder=self.root/"schemes/workflow-fixture/constructions/draft-1"
        self.definition=c.read(self.folder/"definition.json")
        self.definition.update(setup={"kind":"none","delivery_bytes":0,"description":"Test-only byte interface"},
            private_key_representation="One test byte; no cryptographic security",
            size_formulas={"public_key":{"param":"n"},"ciphertext":{"param":"n"},"private_key":1,"shared_secret":1})
        self.definition["configurations"]=[c.select(self.definition,parameters={"n":2})]
        (self.folder/"definition.json").write_text(json.dumps(self.definition))
        (self.folder/"stages.json").write_text(json.dumps({"stages":[{"configuration":self.definition["configurations"][0]["id"]}]}))
        (self.root/"adapter.c").write_text(FIXTURE)
        impl.register(self.definition,"fixture-v1",{"status":"native-adapter","kind":"native","adapter":"adapter.c",
            "label":"INSECURE test fixture","dependency":"Self-contained test code"},root=self.root)
        original=c.construction
        self.patches=ExitStack()
        self.patches.enter_context(patch.object(c,"ROOT",self.root))
        self.patches.enter_context(patch.object(c,"construction",side_effect=lambda scheme,release=None:original(scheme,release,root=self.root)))

    def tearDown(self):
        self.patches.close();self.temp.cleanup()

    def run_fixture(self,name="evaluation",**kwargs):
        return workflow.evaluate("workflow-fixture",self.root/name,memory_mode="rss",**kwargs)

    def test_current_rss_method_and_companion_stack_are_audited_and_preserved(self):
        # Exercise the actual compiled v3 worker, not synthetic measurement values.
        with patch.object(workflow.shutil,"which",return_value=None):
            result=workflow.evaluate("workflow-fixture",self.root/"v3-stack",memory_mode="auto")
        out=Path(result["output"]);plan=c.read(out/"plan.json")
        self.assertEqual(plan["profile"],"serialized-native-honest-v3")
        record=out/"runs"/plan["configurations"][0]["id"]
        receipt=json_from(record/"receipt.json")
        self.assertEqual(receipt["environment"]["rss_method"],native_v3.rss_method(receipt["environment"]["os"]))
        for method in ("rss", "rss-baseline", "stack"):
            observations=[a for a in receipt["memory_attempts"] if a["method"]==method]
            self.assertEqual(len(observations),15)
            self.assertTrue(all(a["outcome"]["status"]=="complete" and a["events"][0]["process_peak_rss_bytes"]>0 for a in observations))
        data=c.read(out/"resources.json",limit=128_000_000)
        self.assertEqual(data["coverage"][0]["standard_native_configurations_measured"],int(data["configurations"][0]["native_evidence"][0]["platform_identified"]))
        self.assertIn("v2/v3",(out/"COVERAGE.md").read_text())
        self.assertEqual(stack.audit(record/"stack8m/stack.json")["measured"],15)
        probe=json_from(record/"stack8m/stack.json")
        self.assertEqual(probe["profile"]["id"],"native-stack-watermark-8m-v2")
        self.assertEqual(probe["environment"]["rss_method"],receipt["environment"]["rss_method"])
        outcome=c.read(out/"workflow.json")["outcomes"][0]
        self.assertEqual([p["phase"] for p in outcome["native_phases"]["phases"]],
            ["materialize_and_validate","native_build","native_collection"])
        self.assertEqual([p["phase"] for p in outcome["orchestration"]["phases"]],
            ["native_total","native_audit","stack_collection","stack_audit_and_compress"])
        for group in (outcome["native_phases"],outcome["orchestration"]):
            self.assertTrue(all(type(p["elapsed_ns"]) is int and p["elapsed_ns"]>0 and p["status"]=="complete" for p in group["phases"]))
        rebuilt=workflow.rebuild(out,self.root/"v3-rebuilt")
        self.assertEqual((Path(rebuilt["output"])/"resources.json").read_bytes(),(out/"resources.json").read_bytes())
        invalid=copy.deepcopy(receipt)
        invalid["memory_attempts"][0]["events"][0]["process_peak_rss_bytes"]=0
        invalid["sha256"]=c.digest({k:v for k,v in invalid.items() if k!="sha256"})
        with self.assertRaisesRegex(ValueError,"Invalid memory"):
            receipts_v3.validate(invalid)
        receipt["environment"]["rss_method"]="old-or-invented-counter"
        receipt["sha256"]=c.digest({k:v for k,v in receipt.items() if k!="sha256"})
        with self.assertRaisesRegex(ValueError,"RSS method"):
            receipts_v3.validate(receipt)

    def test_unlisted_tuple_compiles_measures_and_rebuilds_without_execution(self):
        result=self.run_fixture(parameters=[{"n":3}])
        self.assertEqual(result["status"],"complete-with-unavailable")
        out=Path(result["output"]);data=c.read(out/"resources.json",limit=128_000_000)
        self.assertEqual(len(data["configurations"]),1)
        point=data["configurations"][0]
        self.assertEqual(point["sizes_bytes"]["public_key"],3)
        self.assertEqual(point["native_evidence"][0]["computation"]["encapsulate"]["duration_ns"]["n"],100)
        self.assertTrue(point["native_evidence"][0]["memory_components"]["keygen:rss"]["complete"])
        self.assertEqual(data["routes"][0]["stages"][0]["configuration"],point["configuration"])
        self.assertEqual(data["link_mode"],"relative")
        self.assertIn("workflow-fixture",(out/"dashboard.html").read_text())
        with patch.object(workflow.benchmark,"run",side_effect=AssertionError("Read-only rebuild executed code")):
            rebuilt=workflow.rebuild(out,self.root/"rebuilt")
        self.assertEqual((Path(rebuilt["output"])/"resources.json").read_bytes(),(out/"resources.json").read_bytes())
        self.assertEqual((Path(rebuilt["output"])/"dashboard.html").read_bytes(),(out/"dashboard.html").read_bytes())
        with self.assertRaises(FileExistsError):self.run_fixture(parameters=[{"n":3}])
        (out/"workflow.json").write_text("{}")
        with self.assertRaisesRegex(ValueError,"inventory mismatch"):
            workflow.rebuild(out,self.root/"tampered")
        self.assertFalse((self.root/"tampered").exists())

    def test_compiler_failure_preserves_declarations_and_explicit_gaps(self):
        with patch.object(native_v3,"build",side_effect=ValueError("Fixture compiler rejection")):
            result=self.run_fixture()
        self.assertEqual(result["status"],"incomplete")
        out=Path(result["output"]);data=c.read(out/"resources.json")
        self.assertEqual(data["configurations"][0]["native_evidence"],[])
        self.assertEqual(data["configurations"][0]["sizes_bytes"]["public_key"],2)
        self.assertEqual(data["workflow"]["outcomes"][0]["native"]["status"],"failed")
        phases=data["workflow"]["outcomes"][0]["orchestration"]["phases"]
        self.assertEqual([(p["phase"],p["status"]) for p in phases],[("native_total","failed")])
        self.assertGreaterEqual(phases[0]["elapsed_ns"],0)
        native_phases=data["workflow"]["outcomes"][0]["native_phases"]["phases"]
        self.assertEqual([(p["phase"],p["status"]) for p in native_phases],
            [("materialize_and_validate","complete"),("native_build","failed")])
        self.assertTrue((out/"dashboard.html").is_file())
        self.assertNotIn("supporting_evidence",c.read(out/"plan.json"))
        self.assertFalse((out/"support").exists())

    def test_original_support_receipt_survives_report_and_clean_rebuild(self):
        # An actual archived upstream receipt is only a byte-retention fixture
        # here. It is not evidence that this INSECURE adapter passed those KATs.
        raw=(REPOSITORY/"evidence/liboqs-library-kats-v1.json").read_bytes()
        source=self.root/"library-kats.json";source.write_bytes(raw)
        out=Path(self.run_fixture(supporting_evidence={"library-kats.json":source})["output"])
        name="support/library-kats.json"
        expected={"path":name,"sha256":workflow.sha(source),"bytes":len(raw)}
        self.assertEqual(c.read(out/"plan.json")["supporting_evidence"],[expected])
        self.assertIn(expected,c.read(out/"manifest.json")["files"])
        self.assertEqual((out/name).read_bytes(),raw)
        source.write_text("The source changed after collection; do not regenerate the receipt.")
        with patch.object(workflow.benchmark,"run",side_effect=AssertionError("Rebuild executed code")):
            rebuilt=Path(workflow.rebuild(out,self.root/"rebuilt-support")["output"])
        self.assertEqual((rebuilt/name).read_bytes(),raw)
        self.assertIn(expected,c.read(rebuilt/"manifest.json")["files"])
        # Re-inventorying changed bytes cannot override the plan's commitment.
        (out/name).write_text("{}")
        manifest=c.read(out/"manifest.json")
        manifest["files"]=[{"path":name,"sha256":workflow.sha(out/name),"bytes":2} if row["path"]==name else row for row in manifest["files"]]
        (out/"manifest.json").write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError,"Supporting evidence differs"):
            workflow.rebuild(out,self.root/"changed-support")

    def test_missing_or_escaping_support_cannot_create_an_evaluation(self):
        with self.assertRaises(FileNotFoundError):
            self.run_fixture(supporting_evidence={"library-kats.json":self.root/"missing.json"})
        with self.assertRaisesRegex(ValueError,"Invalid identifier"):
            self.run_fixture(supporting_evidence={"../escape.json":self.root/"missing.json"})
        self.assertFalse((self.root/"evaluation").exists())

    def test_full_memory_requires_instrument_before_creating_outputs(self):
        with patch.object(workflow.platform,"system",return_value="Darwin"):
            with self.assertRaisesRegex(ValueError,"Full memory"):
                workflow.evaluate("workflow-fixture",self.root/"full",memory_mode="full")
            self.assertFalse((self.root/"full").exists())
            self.assertFalse(workflow.instruments("auto")["massif"]["enabled"])

    def test_dependency_map_cannot_silently_skip_a_configuration(self):
        path=self.root/"dependencies.json";path.write_text("{}")
        with self.assertRaisesRegex(ValueError,"exactly the selected"):
            self.run_fixture(dependency_map=path)
        self.assertFalse((self.root/"evaluation").exists())

    def test_separate_setup_requires_the_explicit_flow_workflow(self):
        definition=copy.deepcopy(self.definition)
        definition["configurations"][0]["setup"]={"kind":"public-setup","delivery_bytes":7}
        with patch.object(c,"construction",return_value=definition):
            with self.assertRaisesRegex(ValueError,"evaluate-protocol"):
                self.run_fixture()

    def test_clock_snapshot_does_not_split_a_shared_machine_policy(self):
        from crucible_schemes.projection import comparison_environment
        first={"hardware":{"model name":"Example CPU","cpu MHz":"1800.0"},"frequency_control":"OS managed; not fixed","architecture":"x86_64"}
        second=copy.deepcopy(first);second["hardware"]["cpu MHz"]="3200.0"
        a,observed=comparison_environment(first);b,_=comparison_environment(second)
        self.assertEqual(c.digest(a),c.digest(b))
        self.assertEqual(observed["cpu_mhz_snapshot"],"1800.0")
        self.assertEqual(first["hardware"]["cpu MHz"],"1800.0")
        second["frequency_control"]="Fixed 3200 MHz"
        self.assertNotEqual(c.digest(a),c.digest(comparison_environment(second)[0]))
        second=copy.deepcopy(first);second["hardware"]["model name"]="Different CPU"
        self.assertNotEqual(c.digest(a),c.digest(comparison_environment(second)[0]))


class ProtocolWorkflowTests(unittest.TestCase):
    def test_variable_lengths_setup_failures_and_read_only_regeneration(self):
        from test_protocol import fixture
        from crucible_schemes import protocol_workflow as p
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);fixture(root/"source")
            result=p.evaluate(root/"source",root/"result",trials=2)
            self.assertEqual(result["status"],"incomplete")  # Deliberate failed modes are retained.
            data=c.read(root/"result/graphs/observations.json")
            observations=data["schemes"][0]["observations"]
            good=next(x for x in observations if x["metric"]=="flow-fresh_bytes" and x["subject"]["configuration"]=="good")
            self.assertEqual(good["flow_cost"]["by_category_exact"]["setup"],7)
            failed=next(x for x in observations if x["metric"]=="flow-fresh_bytes" and x["subject"]["configuration"]=="failure")
            self.assertIsNone(failed["value"])
            self.assertIn("Side-channel resistance is outside",(root/"result/dashboard.html").read_text())
            with patch.object(p.modules()[1],"build",side_effect=AssertionError("Rebuild executed native code")):
                workflow.rebuild(root/"result",root/"regenerated")
            self.assertEqual((root/"result/dashboard.html").read_bytes(),(root/"regenerated/dashboard.html").read_bytes())


if __name__=="__main__":unittest.main()
