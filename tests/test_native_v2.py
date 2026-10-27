"""Author-contract and real native protocol checks; fixture is not cryptography."""
from copy import deepcopy
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from crucible_schemes.native_v2 import contract as c,native as n,receipts,report,scaffold
from crucible_schemes.native_v2.observations import comparison_key,validate

HERE=Path(__file__).resolve().parents[1]/"evaluation"


def changed(receipt,edit):
    result=deepcopy(receipt);edit(result);result["sha256"]=c.digest({k:v for k,v in result.items() if k!="sha256"});return result


class FormulaTests(unittest.TestCase):
    def test_exact_integer_arithmetic(self):
        self.assertEqual(c.integer_formula({"ceil_div":[13,8]},{}),2)
        self.assertEqual(c.integer_formula({"add":[{"mul":[384,{"param":"k"}]},32]},{"k":2}),800)
        self.assertEqual(c.integer_formula({"bit_length":[256]},{}),9)

    def test_unexecutable_and_bounded(self):
        for expr in (True,"k * 384",{"param":"missing"},{"ceil_div":[3,0]},2**4097,{"pow":[2,3]}):
            with self.subTest(expr=str(expr)[:30]),self.assertRaises(ValueError): c.integer_formula(expr,{})

    def test_unknown_and_variable_not_fixed(self):
        unknown=c.length_rule({"kind":"unknown","reason":"not specified"},{})
        self.assertIsNone(unknown["exact"])
        r=c.length_rule({"kind":"variable","minimum":0,"maximum":None,"capacity_bytes":20,"rule":"random length","distribution":"unspecified"},{})
        self.assertIsNone(r["maximum"]);self.assertIsNone(r["exact"])
        self.assertTrue(c.check_length(r,20));self.assertFalse(c.check_length(r,21))
        for bad in (None,[],{"kind":"fixed","bytes":-1}):
            with self.assertRaises(ValueError): c.length_rule(bad,{})

    def test_strict_json(self):
        for text in ('{"x":1,"x":2}','{"x":NaN}','{"x":Infinity}'):
            with self.assertRaises(ValueError): c.json_data(text)

    def test_starter_and_paths(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)/"package";p=scaffold.create(root)
            self.assertFalse(p["native_supported"]);self.assertFalse(p["configurations"][0]["runnable_lengths"])
            self.assertEqual(c.embedded({k:v for k,v in p.items() if k!="root"})["package_id"],p["package_id"])
            for path in ("/etc/passwd","../outside","./scheme.json","sub//file"):
                with self.assertRaises(ValueError): c.local_file(root,path)
            (root/"link.txt").symlink_to(root/"specification.txt")
            with self.assertRaises(ValueError): c.local_file(root,"link.txt")
            m=p["manifest"];m["encodings"]={f:{"kind":"fixed","bytes":1 if f=="shared_secret" else 0} for f in c.FIELDS}
            (root/"scheme.json").write_text(json.dumps(m,indent=2).replace('\n','\r\n'))
            q=c.load(root);self.assertTrue(q["configurations"][0]["runnable_lengths"])
            c.embedded({k:v for k,v in q.items() if k!="root"})

    def test_unknown_report_never_becomes_zero(self):
        with tempfile.TemporaryDirectory() as t:
            p=scaffold.create(Path(t)/"starter");b=report.bundle(p)
            records=b["schemes"][0]["observations"]
            self.assertTrue(all(r["value"] is None for r in records))
            self.assertTrue(all(r["status"]!="available" for r in records))
            self.assertIn('sample-median-bytes',report.render(b))

    def test_named_mlkem_formula(self):
        p=c.load(HERE/"examples/mlkem")
        self.assertEqual([x["lengths"]["public_key"]["exact"] for x in p["configurations"]],[800,1184,1568])
        self.assertEqual([x["lengths"]["ciphertext"]["exact"] for x in p["configurations"]],[768,1088,1568])


class NativeProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();base=Path(cls.temp.name);root=base/"fixture"
        p=scaffold.create(root,"INSECURE test fixture","test-fixture")
        shutil.copyfile(HERE/"tests/variable_fixture.c",root/"adapter.c")
        m=p["manifest"];m["parameter_domain"]={"mode":{"type":"string"}}
        modes=("good","failure","capacity","disagree","guard","wrong-length","noisy")
        m["configurations"]=[{"id":mode,"label":mode,"parameters":{"mode":mode}} for mode in modes]
        variable={"kind":"variable","minimum":2,"maximum":9,"capacity_bytes":9,"rule":"Fixture byte copy","distribution":"Periodic fixture, not random cryptography"}
        m["encodings"]={"public_key":variable,"private_key":{"kind":"fixed","bytes":1},"ciphertext":variable,"shared_secret":{"kind":"fixed","bytes":1}}
        m["implementation"]["setup"]={"kind":"fixed-public","artifacts":[{"path":"setup.bin","delivery":"once-per-recipient"}],"description":"Three public test bytes"}
        (root/"setup.bin").write_bytes(b"abc");(root/"scheme.json").write_text(json.dumps(m))
        cls.package=c.load(root);cls.build=n.build(cls.package,base/"build")
        cls.receipt=n.collect(cls.package,cls.build,n.sampling(2,0,3,2))
        cls.summary=receipts.validate(cls.receipt,True)

    @classmethod
    def tearDownClass(cls): cls.temp.cleanup()

    def test_complete_native_calls(self):
        s=self.summary["good"]
        self.assertTrue(all(x["complete"] for x in s["computation"].values()))
        self.assertTrue(all(x["complete"] for x in s["memory"].values()))
        self.assertTrue(all(x["duration_ns"]["n"]==6 for x in s["computation"].values()))

    def test_pair_before_summarizing(self):
        s=self.summary["good"]["lengths"]
        self.assertEqual(s["fresh_exchange"]["median"],11)
        self.assertEqual(s["public_key"]["median"]+s["ciphertext"]["median"],14)
        b=report.bundle(self.package,self.receipt)
        r=next(x for x in b["schemes"][0]["observations"] if x["subject"]["configuration"]=="good" and x["metric"]=="fresh_exchange_bytes")
        self.assertEqual(r["value"],11);self.assertEqual(r["semantics"],"sample-median-bytes")
        self.assertEqual(b["schemes"][0]["setup_artifacts"][0]["bytes"],3)

    def test_failures_retained_and_not_filtered(self):
        for mode in ("failure","capacity","guard","wrong-length","noisy"):
            self.assertFalse(self.summary[mode]["computation"]["keygen"]["complete"],mode)
            self.assertIsNone(self.summary[mode]["computation"]["keygen"]["duration_ns"],mode)
        self.assertFalse(self.summary["disagree"]["computation"]["decapsulate"]["complete"])
        self.assertEqual(self.summary["failure"]["computation"]["encapsulate"]["statuses"]["5"],2)
        self.assertFalse(any(x["complete"] for x in self.summary["capacity"]["memory"].values()))

    def test_unrecognized_stdout_not_archived(self):
        self.assertNotIn("TEST-SECRET-MUST-NOT-BE-ARCHIVED",json.dumps(self.receipt))

    def test_missing_or_duplicate_attempt_rejected(self):
        for field in ("timing_attempts","memory_attempts","fixture_attempts","adapter_checks"):
            with self.subTest(field=field),self.assertRaises(ValueError):
                receipts.validate(changed(self.receipt,lambda r:r[field].pop()))
            with self.assertRaises(ValueError): receipts.validate(changed(self.receipt,lambda r:r[field].append(r[field][0])))

    def test_semantics_checked_after_resigning(self):
        def bad_caps(r): r["timing_attempts"][0]["events"][0]["driver_io_capacity_bytes"]+=1
        def bad_agreement(r):
            e=r["timing_attempts"][0]["events"][2];e["agreement_checked"]=True;e["agreement"]=True
        def bad_skip(r):
            e=r["timing_attempts"][0]["events"][3];e["status"]=5;e["duration_ns"]=None
        def bad_scope(r): r["memory_attempts"][0]["events"][0]["stack_watermark_bytes"]=2
        def bad_formula(r): r["package"]["configurations"][0]["lengths"]["public_key"]["maximum"]=10
        for edit in (bad_caps,bad_agreement,bad_skip,bad_scope,bad_formula):
            with self.subTest(edit=edit.__name__),self.assertRaises(ValueError): receipts.validate(changed(self.receipt,edit))

    def test_one_failed_memory_worker_withholds_series(self):
        def fail(r): r["memory_attempts"][1]["outcome"].update(status="error",exit_code=70)
        s=receipts.validate(changed(self.receipt,fail))
        self.assertFalse(s["good"]["memory"]["keygen:rss"]["complete"])

    def test_report_escape_and_missing_ram(self):
        b=report.bundle(self.package,self.receipt)
        self.assertTrue(all(r["value"] is None for r in b["schemes"][0]["observations"] if r["metric"].startswith("peak_ram")))
        b["schemes"][0]["name"]="</script><script>alert(1)</script>"
        self.assertNotIn("</script><script>alert",report.render(b))

    def test_report_uses_shared_units_and_comparison_scope(self):
        b=report.bundle(self.package,self.receipt)
        for r in b["schemes"][0]["observations"]:
            validate(r)
            if r["method"]["kind"]=="measurement": self.assertEqual(comparison_key(r)[3],"local-run:"+self.receipt["sha256"])
            if r["metric"] in ("classical","quantum"): self.assertNotEqual(r["unit"],"bits")


if __name__=="__main__": unittest.main()
