"""Publication intent and terminal evidence do not manufacture measurements."""
from copy import deepcopy
from contextlib import redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch
import zipfile

from crucible_schemes import publication as p

spec = importlib.util.spec_from_file_location('resource_publisher_cli', p.c.ROOT / 'scripts/publish_resources.py')
cli = importlib.util.module_from_spec(spec); spec.loader.exec_module(cli)


class LifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = p.source_identity('a' * 40, 123, 2)
        cls.snapshot = p.desired(cls.source)
        cls.binding = next(row for row in cls.snapshot['bindings'] if row['binding']['scheme_id']=='dhkem-x25519'
                           and row['binding']['version']=='1')
        cls.key = 'dhkem-x25519@1'
        cls.expected = {k:cls.binding[k] for k in ('fingerprint','producer_sha256')}
        cls.expected['activation_id'] = 'b' * 64
        cls.job = {'id':'99','name':'Measure '+cls.key,'run_id':'123','run_attempt':'2',
                   'status':'completed','conclusion':'timed_out'}

    def receipt(self):
        return {'snapshot_id':'c'*64,'current':True,'bindings':[
            {'scheme_id':row['binding']['scheme_id'],'version':row['binding']['version'],
             'activation_id':'b'*64,'fingerprint':row['fingerprint'],'producer_sha256':row['producer_sha256']}
            for row in self.snapshot['bindings']]}

    def test_measurement_profiles_are_semantic_inputs_and_schedule_changes(self):
        paths={row['path'] for row in p.inputs()}
        self.assertIn('profiles/native-stack-watermark-8m-v1.json',paths)
        self.assertIn('profiles/linux-massif-worker-v2.json',paths)
        old=json.dumps({'bindings':p.registry()}).encode()
        with patch.object(p.subprocess,'check_output',side_effect=['profiles/linux-massif-worker-v2.json\n',old]):
            self.assertEqual(len(p.changed_jobs('a'*40)),14)

    def test_docs_only_source_change_preserves_fingerprints(self):
        another=p.desired(p.source_identity('d'*40,124,1))
        self.assertEqual(another['bindings'],self.snapshot['bindings'])
        self.assertNotEqual(another['source'],self.snapshot['source'])

    def test_stale_missing_conflicting_or_removed_activation_cannot_queue(self):
        selected=[job for job in p.jobs() if job['key']==self.key]
        self.assertEqual(p.activated_jobs(selected,self.snapshot,self.receipt())[0]['expected'],self.expected)
        for change in ('stale','missing','conflict','duplicate','removed'):
            receipt=self.receipt()
            if change=='stale':receipt['current']=False
            elif change=='missing':receipt['bindings'].pop()
            elif change=='conflict':receipt['bindings'][0]['fingerprint']='d'*64
            elif change=='duplicate':receipt['bindings'].append(receipt['bindings'][0])
            else:receipt['bindings']=[row for row in receipt['bindings'] if row['scheme_id']!='dhkem-x25519']
            with self.subTest(change=change),self.assertRaises(ValueError):p.activated_jobs(selected,self.snapshot,receipt)

    def test_planner_checks_current_main_and_announces_full_snapshot_before_queue(self):
        env={'GITHUB_SHA':'a'*40,'GITHUB_RUN_ID':'123','GITHUB_RUN_ATTEMPT':'2'}
        with patch.dict(os.environ,env),patch.object(cli,'github_json',return_value={'object':{'sha':'a'*40}}),\
                patch.object(cli,'upload_json',side_effect=[self.receipt(),{'accepted':True}]) as send:
            result=cli.plan_jobs(None,self.key,'https://crucible.invalid')
            self.assertEqual(len(result),1)
            self.assertEqual(len(send.call_args_list[0].args[0]['bindings']),14)
            self.assertEqual(send.call_args_list[1].args[0]['phase'],'queued')
        with patch.dict(os.environ,env),patch.object(cli,'github_json',return_value={'object':{'sha':'d'*40}}),\
                patch.object(cli,'upload_json') as send,self.assertRaises(ValueError):
            cli.plan_jobs(None,self.key,'https://crucible.invalid')
        send.assert_not_called()

    def test_no_remaining_bindings_still_publishes_removal_snapshot(self):
        empty={'format':'crucible-resource-desired-v1','source':self.source,'bindings':[]}
        env={'GITHUB_SHA':'a'*40,'GITHUB_RUN_ID':'123','GITHUB_RUN_ATTEMPT':'2'}
        with patch.dict(os.environ,env),patch.object(p,'changed_jobs',return_value=[]),\
                patch.object(p,'desired',return_value=empty),\
                patch.object(cli,'github_json',return_value={'object':{'sha':'a'*40}}),\
                patch.object(cli,'upload_json',return_value={'snapshot_id':'c'*64,'current':True,'bindings':[]}) as send:
            self.assertEqual(cli.plan_jobs(None,None,'https://crucible.invalid'),[])
        send.assert_called_once_with(empty,'https://crucible.invalid')

    def test_explicit_all_planner_queues_each_binding_once_after_full_snapshot(self):
        env={'GITHUB_SHA':'a'*40,'GITHUB_RUN_ID':'123','GITHUB_RUN_ATTEMPT':'2'}
        with patch.dict(os.environ,env),patch.object(cli,'github_json',return_value={'object':{'sha':'a'*40}}),\
                patch.object(cli,'upload_json',side_effect=[self.receipt()]+[{'accepted':True}]*14) as send:
            result=cli.plan_jobs(None,'all','https://crucible.invalid')
        self.assertEqual(len(result),14)
        self.assertEqual(len(send.call_args_list),15)
        self.assertEqual(send.call_args_list[0].args[0]['format'],'crucible-resource-desired-v1')
        queued=[call.args[0] for call in send.call_args_list[1:]]
        self.assertEqual({row['scheme_id']+'@'+row['version'] for row in queued},{job['key'] for job in result})
        self.assertTrue(all(row['phase']=='queued' for row in queued))
        with patch.object(cli,'upload_json') as send,self.assertRaisesRegex(ValueError,'No approved'):
            cli.plan_jobs(None,'ALL','https://crucible.invalid')
        send.assert_not_called()

    def test_explicit_all_cli_emits_complete_github_matrix_without_network(self):
        with tempfile.TemporaryDirectory() as directory:
            output=Path(directory)/'github-output'
            with patch.dict(os.environ,{'GITHUB_OUTPUT':str(output)}),\
                    patch.object(sys,'argv',['publish_resources.py','plan','--only','all']),\
                    patch.object(cli,'upload_json',side_effect=AssertionError('collection-only plan must not publish')),\
                    redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(),0)
            values=dict(line.split('=',1) for line in output.read_text().splitlines())
        jobs=json.loads(values['matrix'])['include']
        self.assertEqual(values['count'],'14')
        self.assertEqual(len(jobs),14)
        self.assertEqual({job['key'] for job in jobs},{row['website_scheme']+'@'+row['website_version'] for row in p.registry()})

    def test_job_evidence_is_exact_attempt_binding_and_source_not_matrix_aggregate(self):
        observed={**self.job,'id':99,'run_id':123,'head_sha':'a'*40}
        with patch.object(cli,'github_json',return_value={'jobs':[observed]}) as get:
            self.assertEqual(cli.measurement_job(self.key,self.source),self.job)
            self.assertIn('/attempts/2/jobs?',get.call_args.args[0])
        for altered in ({**observed,'head_sha':'d'*40},{**observed,'name':'Measure another@1'},
                        {**observed,'status':'in_progress'}, {**observed,'run_id':122}):
            with patch.object(cli,'github_json',return_value={'jobs':[altered]}),self.assertRaises(ValueError):
                cli.measurement_job(self.key,self.source)

    def test_timeout_partial_evidence_retained_without_values_or_binaries(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);bundle=root/'partial';bundle.mkdir()
            (bundle/'workflow.json').write_text('{"status":"running","outcomes":[]}')
            (bundle/'build').mkdir();(bundle/'build/worker').write_bytes(b'compiled')
            out=root/'failure.zip'
            result=p.package_failure(bundle,out,key=self.key,source=self.source,expected=self.expected,
                job=self.job,outcome='timed_out',reason='measurement_timeout')
            self.assertEqual(result['partial_status'],'retained')
            with zipfile.ZipFile(out) as archive:
                self.assertEqual(set(archive.namelist()),{'publication.json','failure.json','partial/workflow.json'})
                publication=json.loads(archive.read('publication.json'));failure=json.loads(archive.read('failure.json'))
                self.assertEqual(publication['outcome'],'timed_out')
                self.assertNotIn('resources_sha256',publication)
                self.assertEqual(failure['files'][0]['sha256'],p.workflow.sha(bundle/'workflow.json'))
            with self.assertRaises(ValueError):
                p.package_failure(bundle,out,key=self.key,source=self.source,expected=self.expected,
                    job=self.job,outcome='timed_out',reason='measurement_timeout')

    def test_missing_capacity_and_escaping_partial_are_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);missing=root/'missing'
            args=dict(key=self.key,source=self.source,expected=self.expected,job=self.job,
                      outcome='timed_out',reason='measurement_timeout')
            result=p.package_failure(missing,root/'empty.zip',**args)
            self.assertEqual(result['partial_status'],'unavailable')
            bundle=root/'partial';bundle.mkdir();(bundle/'record.json').write_text('x'*10000)
            with patch.object(p,'MAX_EXPANDED',4096):
                result=p.package_failure(bundle,root/'bounded.zip',**args)
            self.assertEqual(result['partial_status'],'omitted_capacity')
            (bundle/'escape.json').symlink_to(root/'empty.zip')
            with self.assertRaises(ValueError):p.package_failure(bundle,root/'escape.zip',**args)

    def test_changed_inputs_or_wrong_execution_fail_before_packaging(self):
        for field in ('fingerprint','producer_sha256'):
            expected={**self.expected,field:'e'*64}
            with self.assertRaises(ValueError):p.checked_expected(self.binding['binding'],expected)
        with self.assertRaises(ValueError):p.checked_job({**self.job,'run_attempt':'1'},self.key,self.source)
        # A deliberate rollback has identical semantic inputs but a NEW
        # server activation; the producer passes the new identity unchanged.
        rollback={**self.expected,'activation_id':'f'*64}
        self.assertEqual(p.checked_expected(self.binding['binding'],rollback),rollback)

    def test_complete_envelope_pins_activation_and_projection_identity(self):
        # Synthetic structural packaging fixture; audit=False is explicit. The
        # separate workflow tests exercise real collectors and clean auditing.
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);bundle=root/'bundle';bundle.mkdir()
            binding=self.binding['binding']
            definition=p.c.construction(binding['scheme'],binding['release'])
            implementation=p.implementations.select(definition,binding['implementation']['id'])
            plan={'scheme':binding['scheme'],'release':binding['release'],
                'definition_sha256':binding['definition_sha256'],'implementation':implementation,
                'configurations':[{'id':row['configuration']} for row in binding['profiles']]}
            outcomes={'status':'complete','outcomes':[{field:{'status':'measured'}
                for field in ('native','rss','stack','massif')} for _ in binding['profiles']]}
            docs={'plan.json':plan,'workflow.json':outcomes,'resources.json':{'configurations':[]}}
            for name,value in docs.items():(bundle/name).write_bytes(p.c.canonical(value))
            # Preserve actual historical receipt bytes as an archive-plumbing
            # fixture; this synthetic bundle makes no new KAT execution claim.
            support='support/library-kats.json'
            raw=(p.c.ROOT/'evidence/liboqs-library-kats-v1.json').read_bytes()
            (bundle/'support').mkdir();(bundle/support).write_bytes(raw)
            (bundle/'manifest.json').write_bytes(p.c.canonical({'files':[
                {'path':name,'sha256':p.workflow.sha(bundle/name),'bytes':(bundle/name).stat().st_size} for name in [*docs,support]]}))
            output=root/'complete.zip'
            p.package(bundle,output,key=self.key,commit=self.source['commit'],run_id='123',run_attempt='2',
                      audit=False,expected=self.expected)
            with zipfile.ZipFile(output) as archive:
                value=json.loads(archive.read('publication.json'))
                self.assertEqual(value['expected'],self.expected);self.assertEqual(value['outcome'],'complete')
                self.assertEqual(value['source'],self.source)
                self.assertEqual(value['resources_sha256'],p.workflow.sha(bundle/'resources.json'))
                self.assertEqual(archive.read('bundle/'+support),raw)
                retained=json.loads(archive.read('bundle/manifest.json'))
                self.assertIn({'path':support,'sha256':p.workflow.sha(bundle/support),'bytes':len(raw)},retained['files'])

    def test_failure_cannot_relabel_a_successful_job_as_timeout(self):
        with tempfile.TemporaryDirectory() as directory,self.assertRaises(ValueError):
            p.package_failure(Path(directory)/'none',Path(directory)/'out.zip',key=self.key,source=self.source,
                expected=self.expected,job={**self.job,'conclusion':'success'},outcome='timed_out',reason='measurement_timeout')

    def test_failure_finalizer_uses_observed_timeout_and_retains_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            output=Path(directory)/'timeout.zip'
            with patch.object(cli,'workflow_source',return_value=self.source),\
                    patch.object(cli,'measurement_job',return_value=self.job),\
                    patch.object(cli,'upload_json',return_value={'accepted':True}) as event,\
                    patch.object(cli,'upload',return_value={'current':False}) as upload:
                result=cli.finalize(Path(directory)/'missing',output,self.key,self.expected,origin='https://crucible.invalid')
            self.assertEqual(result['outcome'],'timed_out')
            self.assertEqual(event.call_args.args[0]['phase'],'timed_out')
            self.assertTrue(output.is_file());upload.assert_called_once_with(output,'https://crucible.invalid')

    def test_incomplete_and_audit_failure_are_distinct_durable_reports(self):
        for conclusion,outcome,reason in [('failure','incomplete','measurement_incomplete'),
                                          ('success','failed','archive_audit_failed')]:
            with self.subTest(conclusion=conclusion),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);bundle=root/'bundle';bundle.mkdir()
                (bundle/'workflow.json').write_text('{"status":"incomplete","outcomes":[]}')
                job={**self.job,'conclusion':conclusion}
                with patch.object(cli,'workflow_source',return_value=self.source),\
                        patch.object(cli,'measurement_job',return_value=job):
                    result=cli.finalize(bundle,root/'report.zip',self.key,self.expected)
                self.assertEqual(result['outcome'],outcome)
                with zipfile.ZipFile(root/'report.zip') as archive:
                    failure=json.loads(archive.read('failure.json'))
                    self.assertEqual(failure['reason'],reason)
                    self.assertEqual(failure['measurement_job']['conclusion'],conclusion)
                    self.assertIn('partial/workflow.json',archive.namelist())

    def test_collection_only_archive_cannot_be_uploaded(self):
        with tempfile.TemporaryDirectory() as directory:
            archive=Path(directory)/'v1.zip'
            with zipfile.ZipFile(archive,'w') as out:out.writestr('publication.json',json.dumps({'format':p.FORMAT}))
            with patch.object(cli,'transfer') as send,self.assertRaises(ValueError):cli.upload(archive,'https://crucible.invalid')
            send.assert_not_called()

    def test_retaining_failure_evidence_does_not_mark_the_publisher_job_successful(self):
        with patch.object(sys,'argv',['publish_resources.py','finalize','missing','--key',self.key,'--output','unused']),\
                patch.object(cli,'finalize',return_value={'outcome':'failed','artifact':'retained.zip'}),\
                patch('builtins.print'):
            self.assertEqual(cli.main(),2)

    def test_workflow_keeps_measurement_without_oidc_and_fixed_sampling(self):
        text=(p.c.ROOT/'.github/workflows/publish-resources.yml').read_text()
        measure=text.split('  measure:',1)[1].split('  publish:',1)[0]
        self.assertNotIn('id-token:',measure)
        self.assertIn('name: Measure ${{ matrix.key }}',measure)
        self.assertIn('timeout-minutes: 120',measure)
        self.assertIn('resource-${{ matrix.scheme }}-${{ matrix.release }}-${{ github.run_attempt }}',measure)
        self.assertEqual(p.workflow.SAMPLING,{'workers':5,'warmups':3,'trials':20,'memory_trials':5})

    def test_failed_shared_preparation_becomes_failure_not_a_completed_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);job={**self.job,'conclusion':'failure'}
            with patch.object(cli,'workflow_source',return_value=self.source),\
                    patch.object(cli,'measurement_job',return_value=job),\
                    patch.object(cli,'upload_json',return_value={'accepted':True}) as event,\
                    patch.object(cli,'upload',return_value={'current':False}):
                result=cli.finalize(root/'no-measurement',root/'report.zip',self.key,self.expected,origin='https://crucible.invalid')
            self.assertEqual(result['outcome'],'failed')
            self.assertEqual(event.call_args.args[0]['phase'],'failed')
            with zipfile.ZipFile(root/'report.zip') as archive:
                self.assertNotIn('bundle/resources.json',archive.namelist())
                failure=json.loads(archive.read('failure.json'))
                self.assertEqual(failure['reason'],'measurement_failed')
        text=(p.c.ROOT/'.github/workflows/publish-resources.yml').read_text()
        preparation=text.split('  dependencies:',1)[1].split('  measure:',1)[0]
        self.assertNotIn('id-token:',preparation)
        measure=text.split('  measure:',1)[1].split('  publish:',1)[0]
        self.assertIn("if: always() && needs.plan.result == 'success'",measure)
        self.assertIn("'measurements_started': False",measure)

    def test_single_binding_skips_shared_preparation_but_keeps_measurement(self):
        rows=cli.plan_jobs(None,self.key)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['shared_dependency'],'')
        rows=cli.plan_jobs(None,'all')
        self.assertEqual(sum(row['shared_dependency']=='openssl' for row in rows),6)
        self.assertEqual(sum(row['shared_dependency']=='liboqs' for row in rows),8)
        for filename,jobname in [('publish-resources.yml','measure'),('evaluate.yml','evaluate')]:
            text=(p.c.ROOT/'.github/workflows'/filename).read_text()
            preparation=text.split('  dependencies:',1)[1].split('  '+jobname+':',1)[0]
            self.assertIn("if: needs.plan.outputs.shared_count != '0'",preparation)
            consumer=text.split('  '+jobname+':',1)[1]
            self.assertIn("if: always() && needs.plan.result == 'success'",consumer)
            self.assertIn("if: matrix.shared_dependency != ''",consumer)
            self.assertIn("matrix.shared_dependency && '.local/shared-dependency-download' || ''",consumer)

    def test_benchmark_publication_requires_an_explicit_main_branch_dispatch(self):
        text=(p.c.ROOT/'.github/workflows/publish-resources.yml').read_text()
        triggers=text.split('on:',1)[1].split('\npermissions:',1)[0]
        self.assertIn('\n  workflow_dispatch:',triggers)
        for trigger in ('push:', 'schedule:', 'pull_request:', 'workflow_run:'):
            self.assertNotIn('\n  '+trigger,triggers)
        self.assertIn("if: github.ref == 'refs/heads/main' && github.event_name == 'workflow_dispatch'",text)
        self.assertIn('default: false',triggers.split('      publish:',1)[1])
        self.assertIn('default: dhkem-x25519@1',triggers.split('      binding:',1)[1].split('      publish:',1)[0])
        self.assertIn('enter all for every approved release',triggers)
        self.assertEqual(text.count('PUBLISH: ${{ inputs.publish }}'),2)
        self.assertNotIn("github.event_name == 'push'",text)


if __name__=='__main__':unittest.main()
