"""Authentication diagnostics cannot leak token claims or turn into a verifier."""
import base64
import importlib.util
import io
import json
import os
from pathlib import Path
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

spec = importlib.util.spec_from_file_location('publisher_diagnostics', Path(__file__).resolve().parents[1] / 'scripts/publish_resources.py')
cli = importlib.util.module_from_spec(spec); spec.loader.exec_module(cli)


def token(claims, header=None):
    def encoded(value): return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip('=')
    return encoded(header or {'alg':'RS256','typ':'JWT'}) + '.' + encoded(claims) + '.fake-signature'


class IdentityDiagnosticsTests(unittest.TestCase):
    def test_claims_and_arbitrary_fields_are_only_compared_never_returned(self):
        sentinel = 'PRIVATE_SENTINEL_do_not_log'
        claims = {key: sentinel for key in ('iss','aud','repository','repository_id','sub','job_workflow_ref','environment')}
        claims['extra_private_claim'] = sentinel
        result = cli.identity_diagnostics(token(claims, {'alg':sentinel,'typ':sentinel,'kid':sentinel}), 'https://crucible.invalid/api/resource-publications')
        self.assertTrue(result['decodable'])
        self.assertTrue(result['reusable_workflow_present'])
        self.assertFalse(result['subject_matches'])
        self.assertNotIn(sentinel, json.dumps(result))
        self.assertTrue(all(type(value) is bool for value in result.values()))

    def test_actual_expected_fields_and_time_are_checked_without_authentication(self):
        now = int(time.time())
        workflow = 'countableclouds/crucible-schemes/.github/workflows/publish-resources.yml@refs/heads/main'
        claims = dict(iss='https://token.actions.githubusercontent.com', aud='https://crucible.invalid/api/resource-publications',
            repository='countableclouds/crucible-schemes',repository_id='1435154180',repository_owner_id='24554788',
            ref='refs/heads/main',ref_type='branch',workflow_ref=workflow,sha='a'*40,workflow_sha='a'*40,
            run_id='123',run_attempt='1',sub='repo:countableclouds/crucible-schemes:ref:refs/heads/main',
            event_name='workflow_dispatch',iat=now,nbf=now-1,exp=now+300)
        with patch.dict(os.environ, {'GITHUB_SHA':'a'*40,'GITHUB_RUN_ID':'123','GITHUB_RUN_ATTEMPT':'1'}):
            result = cli.identity_diagnostics(token(claims), claims['aud'])
        self.assertTrue(all(value for key,value in result.items() if key not in {
            'reusable_workflow_present','reusable_workflow_matches','environment_present','job_source_present','job_source_matches'}))
        self.assertFalse(result['reusable_workflow_present'])
        self.assertFalse(result['job_source_present'])
        self.assertFalse(result['job_source_matches'])
        claims['job_workflow_ref'] = workflow
        claims['job_workflow_sha'] = 'a'*40
        with patch.dict(os.environ, {'GITHUB_SHA':'a'*40}):
            result = cli.identity_diagnostics(token(claims), claims['aud'])
        self.assertTrue(result['job_source_present'])
        self.assertTrue(result['job_source_matches'])
        claims['iat'] = str(now)
        self.assertFalse(cli.identity_diagnostics(token(claims), claims['aud'])['time_claims_valid'])

    def test_malformed_oversized_and_non_object_tokens_are_bounded(self):
        for value in (None, 'x'*16385, 'a.b.c', token([])):
            self.assertEqual(cli.identity_diagnostics(value, 'https://crucible.invalid'), {'decodable':False})

    def test_response_classification_is_bounded_and_allowlisted(self):
        cases = [('A resource publisher credential is required.','credential_missing_or_browser_headers'),
            ('Invalid or expired resource publication identity.','identity_rejected'),('PRIVATE_SENTINEL','unclassified')]
        for detail, expected in cases:
            exc = HTTPError('https://crucible.invalid',401,'rejected',{},io.BytesIO(json.dumps({'detail':detail}).encode()))
            self.assertEqual(cli.rejection_reason(exc), expected)
        exc = HTTPError('https://crucible.invalid',401,'rejected',{},io.BytesIO(b'x'*10000))
        self.assertEqual(cli.rejection_reason(exc), 'unclassified')

    def test_401_is_not_retried_and_no_token_or_response_content_is_logged(self):
        secret = 'PRIVATE_SENTINEL_do_not_log'
        token_response = io.BytesIO(json.dumps({'value':token({'sub':secret})}).encode())
        exc = HTTPError('https://crucible.invalid',401,'rejected',{},io.BytesIO(json.dumps({'detail':secret}).encode()))
        with patch.dict(os.environ, {'ACTIONS_ID_TOKEN_REQUEST_URL':'https://github.invalid/token',
                'ACTIONS_ID_TOKEN_REQUEST_TOKEN':secret}), patch.object(cli.urllib.request,'build_opener') as opener,\
                patch.object(cli.time,'sleep') as sleep, patch('sys.stderr',new_callable=io.StringIO) as output:
            opener.return_value.open.side_effect = [token_response, exc]
            with self.assertRaisesRegex(RuntimeError, 'HTTP 401'):
                cli.transfer(b'{}', 'https://crucible.invalid', 'application/json')
            self.assertNotIn(secret, output.getvalue())
            self.assertIn('unverified_claim_checks', output.getvalue())
            self.assertEqual(opener.return_value.open.call_count, 2)
            sleep.assert_not_called()
