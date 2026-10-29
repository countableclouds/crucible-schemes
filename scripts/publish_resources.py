#!/usr/bin/env python3
"""Plan, audit/package and publish approved resource measurements to Crucible."""
import argparse
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from crucible_schemes import publication, shared_dependencies


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def endpoint_for(origin):
    parsed = urllib.parse.urlsplit(origin)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
        raise ValueError("Publication destination must be an HTTPS origin without a trailing slash")
    return origin + "/api/resource-publications"


def identity_diagnostics(token, endpoint):
    """Boolean-only hints about an unverified token; never authenticate with this.

    GitHub tokens must stay ephemeral. Do not log their bytes, arbitrary claims,
    response bodies or headers, even when a publisher rejects a request.
    """
    try:
        if not isinstance(token, str) or len(token) > 16384:
            return {"decodable": False}
        head, body, _ = token.split('.')
        def decode(part):
            value = json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
            if not isinstance(value, dict): raise ValueError('Expected an object')
            return value
        header, claims = decode(head), decode(body)
        workflow = publication.REPOSITORY + '/.github/workflows/publish-resources.yml@refs/heads/main'
        expected = {
            'iss': 'https://token.actions.githubusercontent.com', 'aud': endpoint,
            'repository': publication.REPOSITORY, 'repository_id': '1435154180',
            'repository_owner_id': '24554788', 'ref': 'refs/heads/main',
            'ref_type': 'branch', 'workflow_ref': workflow,
            'sha': os.environ.get('GITHUB_SHA'), 'workflow_sha': os.environ.get('GITHUB_SHA'),
            'run_id': os.environ.get('GITHUB_RUN_ID'), 'run_attempt': os.environ.get('GITHUB_RUN_ATTEMPT'),
        }
        result = {key + '_matches': claims.get(key) == value for key, value in expected.items()}
        result.update(decodable=True, algorithm_matches=header.get('alg') == 'RS256',
            type_matches=header.get('typ') == 'JWT',
            subject_matches=claims.get('sub') in {
                'repo:' + publication.REPOSITORY + ':ref:refs/heads/main',
                'repo:countableclouds@24554788/crucible-schemes@1435154180:ref:refs/heads/main'},
            event_matches=claims.get('event_name') == 'workflow_dispatch',
            reusable_workflow_present=bool(claims.get('job_workflow_ref')),
            reusable_workflow_matches=claims.get('job_workflow_ref') == workflow,
            job_source_present=bool(claims.get('job_workflow_sha')),
            job_source_matches=bool(claims.get('job_workflow_sha')) and claims.get('job_workflow_sha') == os.environ.get('GITHUB_SHA'),
            environment_present=bool(claims.get('environment')))
        now = time.time()
        result['time_claims_valid'] = (all(type(claims.get(k)) is int for k in ('iat','nbf','exp'))
            and claims['nbf'] <= now + 30 and now < claims['exp']
            and now - 600 <= claims['iat'] <= now + 30 and 0 < claims['exp'] - claims['iat'] <= 900)
        return result
    except Exception:
        return {"decodable": False}


def rejection_reason(exc):
    """Classify only known public error text, with a bounded response read."""
    known = {
        'A resource publisher credential is required.': 'credential_missing_or_browser_headers',
        'Invalid or expired resource publication identity.': 'identity_rejected',
    }
    try:
        raw = exc.read(2049)
        if len(raw) > 2048: return 'unclassified'
        return known.get(json.loads(raw).get('detail'), 'unclassified')
    except Exception:
        return 'unclassified'
    finally:
        exc.close()


def transfer(raw, origin, content_type):
    endpoint = endpoint_for(origin)
    opener = urllib.request.build_opener(NoRedirect)
    for attempt in range(3):
        request_url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
        parsed = urllib.parse.urlsplit(request_url)
        if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Invalid GitHub OIDC request URL")
        separator = "&" if "?" in request_url else "?"
        request = urllib.request.Request(request_url + separator + urllib.parse.urlencode({"audience": endpoint}),
            headers={"Authorization": "Bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})
        with opener.open(request, timeout=15) as response:
            token = json.load(response)["value"]
        request = urllib.request.Request(endpoint, data=raw, method="POST",
            headers={"Authorization": "Bearer " + token, "Content-Type": content_type})
        try:
            with opener.open(request, timeout=120) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            if exc.code not in {429, 502, 503, 504} or attempt == 2:
                if exc.code == 401:
                    diagnostic = {'reason': rejection_reason(exc),
                        'unverified_claim_checks': identity_diagnostics(token, endpoint)}
                    print('Resource identity diagnostic: ' + json.dumps(diagnostic, sort_keys=True), file=sys.stderr)
                raise RuntimeError(f"Resource publication rejected (HTTP {exc.code}); inspect the retained report before retrying") from None
        except urllib.error.URLError:
            if attempt == 2:
                raise RuntimeError("Publication transfer failed; retry the same archived publication") from None
        time.sleep(10 * (attempt + 1))


def upload(path, origin):
    publication.check_archive_limits(path)
    import zipfile
    with zipfile.ZipFile(path) as archive:
        value = json.loads(archive.read('publication.json'))
        if value.get('format') != 'crucible-website-publication-v2':
            raise ValueError("Live publication requires an authenticated desired activation")
    return transfer(path.read_bytes(), origin, 'application/zip')


def upload_json(value, origin):
    raw = publication.c.canonical(value)
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError("Resource state exceeds its bounded JSON envelope")
    return transfer(raw, origin, 'application/json')


def github_json(path):
    if not path.startswith('/repos/' + publication.REPOSITORY + '/'):
        raise ValueError("Foreign GitHub repository request")
    request = urllib.request.Request('https://api.github.com' + path, headers={
        'Authorization': 'Bearer ' + os.environ['GITHUB_TOKEN'],
        'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'})
    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(request, timeout=20) as response:
            raw = response.read(8 * 1024 * 1024 + 1)
            if len(raw) > 8 * 1024 * 1024: raise ValueError('Oversized GitHub response')
            return json.loads(raw)
    except (urllib.error.HTTPError, urllib.error.URLError):
        raise RuntimeError('GitHub workflow evidence could not be checked; no state was fabricated') from None


def workflow_source():
    return publication.source_identity(os.environ.get('GITHUB_SHA'), os.environ.get('GITHUB_RUN_ID'),
                                       os.environ.get('GITHUB_RUN_ATTEMPT'))


def plan_jobs(base, only, origin=None):
    result = publication.changed_jobs(base, only)
    if origin is not None:
        endpoint_for(origin)
        source = workflow_source()
        current = github_json('/repos/' + publication.REPOSITORY + '/git/ref/heads/main')
        if current.get('object', {}).get('sha') != source['commit']:
            raise ValueError('This workflow no longer describes current main; it cannot change desired resources')
        snapshot = publication.desired(source)
        receipt = upload_json(snapshot, origin)
        result = publication.activated_jobs(result, snapshot, receipt)
        for job in result:
            upload_json(publication.event(job['key'], job['expected'], source, 'queued', 'scheduled'), origin)
    return shared_dependencies.selections(result)


def measurement_job(key, source):
    # Exact-attempt API avoids mixing jobs from a previous rerun. No timestamp
    # or aggregate matrix result is used to guess this binding's conclusion.
    jobs = []
    for page in range(1, 11):
        path = '/repos/' + publication.REPOSITORY + '/actions/runs/' + source['run_id'] + '/attempts/' + source['run_attempt'] + '/jobs?per_page=100&page=' + str(page)
        value = github_json(path); rows = value['jobs']; jobs.extend(rows)
        if len(rows) < 100: break
    else:
        raise ValueError('Workflow job inventory exceeds its inspection limit')
    matches = [row for row in jobs if row.get('name') == 'Measure ' + key]
    if len(matches) != 1:
        raise ValueError('Exactly one measurement job must match this binding')
    row = matches[0]
    if row.get('head_sha') != source['commit'] or str(row.get('run_id')) != source['run_id']:
        raise ValueError('Measurement job source differs from this workflow')
    result = {field: row[field] for field in ('name', 'status', 'conclusion')}
    result.update(id=str(row['id']), run_id=source['run_id'], run_attempt=source['run_attempt'])
    publication.checked_job(result, key, source)
    return result


def finalize(bundle, output, key, expected, *, origin=None):
    source = workflow_source(); job = measurement_job(key, source)
    output = Path(output)
    if output.exists(): raise ValueError('Publication output already exists')
    outcome, reason = 'failed', 'measurement_failed'
    if job['conclusion'] == 'success':
        with tempfile.TemporaryDirectory(prefix='crucible-clean-audit-') as directory:
            temporary = Path(directory) / 'complete.zip'
            try:
                result = publication.package(bundle, temporary, key=key, commit=source['commit'],
                    run_id=source['run_id'], run_attempt=source['run_attempt'], expected=expected)
            except (ValueError, KeyError, TypeError, OSError) as error:
                reason = 'artifact_unavailable' if not Path(bundle).is_dir() else 'archive_capacity' if 'limit' in str(error) else 'archive_audit_failed'
            else:
                output.parent.mkdir(parents=True, exist_ok=True)
                with output.open('xb') as destination, temporary.open('rb') as incoming:
                    import shutil
                    shutil.copyfileobj(incoming, destination)
                result.update(artifact=str(output), outcome='complete')
                if origin: result['receipt'] = upload(output, origin)
                return result
    elif job['conclusion'] == 'timed_out': outcome, reason = 'timed_out', 'measurement_timeout'
    elif job['conclusion'] == 'cancelled': outcome, reason = 'cancelled', 'measurement_cancelled'
    elif job['conclusion'] == 'failure':
        try:
            state = publication.c.read(Path(bundle) / 'workflow.json')
            if state.get('status') == 'incomplete': outcome, reason = 'incomplete', 'measurement_incomplete'
        except (ValueError, KeyError, TypeError, OSError): pass
    if expected is None:
        raise ValueError('Collection-only run did not produce a complete report; its raw artifact is retained')
    result = publication.package_failure(bundle, output, key=key, source=source, expected=expected,
        job=job, outcome=outcome, reason=reason)
    if origin:
        # A report carries immutable terminal evidence. Event delivery does not
        # turn missing numeric observations into a completed measurement.
        phase = outcome if outcome in {'cancelled', 'timed_out'} else 'failed'
        upload_json(publication.event(key, expected, source, phase, reason), origin)
        result['receipt'] = upload(output, origin)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan")
    plan.add_argument("--base"); plan.add_argument("--only", help="Approved scheme, scheme@release, or all for every approved binding")
    plan.add_argument('--origin')
    pack = commands.add_parser("package")
    pack.add_argument("bundle", type=Path); pack.add_argument("--key", required=True)
    pack.add_argument("--output", type=Path, required=True)
    pack.add_argument("--commit", default=os.environ.get("GITHUB_SHA"))
    pack.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID"))
    pack.add_argument("--run-attempt", default=os.environ.get("GITHUB_RUN_ATTEMPT"))
    pack.add_argument('--expected', default=os.environ.get('EXPECTED') or None)
    finish = commands.add_parser('finalize')
    finish.add_argument('bundle', type=Path); finish.add_argument('--key', required=True)
    finish.add_argument('--output', type=Path, required=True)
    finish.add_argument('--expected', default=os.environ.get('EXPECTED') or None)
    finish.add_argument('--origin')
    send = commands.add_parser("upload")
    send.add_argument("archive", type=Path); send.add_argument("--origin", required=True)
    args = parser.parse_args()
    if args.command == "plan":
        result = plan_jobs(args.base, args.only, args.origin)
        if os.getenv("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a") as out:
                out.write("matrix=" + json.dumps({"include": result}, separators=(",", ":")) + "\n")
                out.write("count=" + str(len(result)) + "\n")
                out.write("shared_count=" + str(len({row['shared_dependency'] for row in result} - {''})) + "\n")
    elif args.command == "package":
        result = publication.package(args.bundle, args.output, key=args.key, commit=args.commit,
                                     run_id=args.run_id, run_attempt=args.run_attempt,
                                     expected=json.loads(args.expected) if args.expected else None)
    elif args.command == 'finalize':
        result = finalize(args.bundle, args.output, args.key,
            json.loads(args.expected) if args.expected else None, origin=args.origin)
    else:
        result = upload(args.archive, args.origin)
    print(json.dumps(result, sort_keys=True))
    return 2 if args.command == 'finalize' and result['outcome'] != 'complete' else 0


if __name__ == "__main__":
    raise SystemExit(main())
