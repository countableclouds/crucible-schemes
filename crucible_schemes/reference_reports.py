"""Portable reference reports; this module never executes scheme code."""
from pathlib import Path
import html
import json
import shutil

from . import catalogue as c, implementations, workflow, projection, dashboard
from .evidence import json_from

FORMAT = "crucible-reference-batch-v1"
sha = workflow.sha
write = workflow.write


def file_inventory(root):
    return {"files":[{"path":str(p.relative_to(root)), "bytes":p.stat().st_size, "sha256":sha(p)}
                     for p in sorted(root.rglob("*")) if p.is_file() and p != root/"inventory.json"]}


def verify_inventory(root, manifest):
    seen = set()
    for row in manifest["files"]:
        name = row["path"]; path = c.local_file(root, name)
        if name in seen or path.stat().st_size != row["bytes"] or sha(path) != row["sha256"]:
            raise ValueError("Stored evidence inventory mismatch")
        seen.add(name)
    actual = {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and p != root/"inventory.json"}
    if actual != seen: raise ValueError("Unexpected or missing stored evidence files")
    return seen


def measurement_settings(out, batch):
    """Bind readable settings to the actual retained plans and native receipts.

    This is offline consistency checking, not attestation of the physical host.
    A report must not acquire another machine/profile merely by changing a label.
    """
    out = Path(out)
    profile = batch['profile']
    if (profile.get('format') != 'crucible-reference-machine-v1'
            or profile.get('sha256') != c.digest({k: v for k, v in profile.items() if k != 'sha256'})):
        raise ValueError('Measurement settings have an invalid machine profile')
    if batch.get('format') != FORMAT or batch.get('status') not in ('complete', 'incomplete'):
        raise ValueError('Measurement settings require a finished batch')
    requests, entries = batch['requests'], batch['entries']
    ids = [r['configuration']['id'] for r in requests]
    if not ids or len(set(ids)) != len(ids) or ids != [e['configuration'] for e in entries]:
        raise ValueError('Measurement settings lack the complete planned selection')
    runs = []
    for wanted, entry in zip(requests, entries):
        identifier = wanted['configuration']['id']
        if (wanted.get('sha256') != c.digest({k: v for k, v in wanted.items() if k != 'sha256'})
                or entry['request_sha256'] != wanted['sha256']
                or wanted['profile_sha256'] != profile['sha256']
                or wanted['definition_sha256'] != c.digest(batch['definition'])
                or wanted['specification_sha256'] != batch['definition']['specification_sha256']
                or wanted['implementation'] != batch['implementation']
                or wanted['producer_sha256'] != c.digest(batch['producer_inputs'])
                or wanted['sampling'] != profile['policy']['sampling']):
            raise ValueError('Measurement settings differ from the frozen collection request')
        folder = 'runs/' + identifier
        if entry['bundle'] != folder or not implementations.SHA.fullmatch(identifier):
            raise ValueError('Measurement settings refer to another configuration')
        plan = c.read(c.local_file(out, folder + '/plan.json'))
        if (plan['sha256'] != c.digest({k: v for k, v in plan.items() if k != 'sha256'})
                or plan['definition_sha256'] != wanted['definition_sha256']
                or plan['implementation'] != wanted['implementation']
                or plan['configurations'] != [wanted['configuration']]
                or plan['sampling'] != wanted['sampling']
                or plan['profile'] != profile['policy']['native_profile']
                or plan['memory_mode'] != wanted['memory_mode']
                or plan['instruments'] != wanted['instruments']):
            raise ValueError('Measurement settings differ from the executed plan')
        dependency = plan['dependencies'][identifier]
        if (dependency['record_sha256'] != wanted['dependency']['record_sha256']
                or [r['sha256'] for r in dependency['libraries']] !=
                [r['sha256'] for r in wanted['dependency']['libraries']]):
            raise ValueError('Measurement settings differ from the linked dependency request')
        if entry['selected_attempt'] != len(entry['history']) or not entry['history']:
            raise ValueError('Measurement settings require the retained latest attempt')
        attempt = entry['history'][-1]
        row = {'configuration': identifier, 'alias': wanted['configuration'].get('alias', identifier),
               'parameters': wanted['configuration']['parameters'], 'status': attempt['status'],
               'started_utc': attempt['started_utc'], 'finished_utc': attempt['finished_utc'],
               'reused': entry['reused'], 'selected_attempt': entry['selected_attempt'],
               'after_machine_check': attempt.get('after'),
               'plan': {'path': folder + '/plan.json', 'sha256': sha(out/folder/'plan.json')},
               'memory_mode': wanted['memory_mode'], 'instruments': wanted['instruments'],
               'dependency': wanted['dependency'], 'native': None}
        record_path = out/folder/'runs'/identifier/'record.json'
        if record_path.is_file():
            record = c.read(record_path)
            receipt_path = record_path.parent/'receipt.json'
            if not receipt_path.exists(): receipt_path = receipt_path.with_suffix('.json.gz')
            receipt = json_from(receipt_path)
            if (record['configuration'] != identifier or receipt['sampling'] != wanted['sampling']
                    or receipt['profile']['id'] != plan['profile']
                    or record['implementation'] != {'id': batch['implementation']['id'],
                                                     'sha256': c.digest(batch['implementation'])}):
                raise ValueError('Measurement settings differ from the native receipt')
            actual, _ = projection.comparison_environment(receipt['environment'], profile)
            # RAM on Linux is separately checked against the profile tolerance;
            # on Darwin readers it is preserved as a recorded host field.
            actual.pop('memory', None)
            if actual != profile['machine']['environment']:
                raise ValueError('Native receipt was collected on a different machine or settings')
            row['native'] = {'record': str(record_path.relative_to(out)), 'record_sha256': sha(record_path),
                'receipt': str(receipt_path.relative_to(out)), 'receipt_sha256': sha(receipt_path),
                'environment': receipt['environment'], 'build': receipt['build'],
                'method': receipt['profile'], 'sampling': receipt['sampling']}
        runs.append(row)
    settings = {'format': 'crucible-measurement-settings-v1', 'batch_sha256': sha(out/'batch.json'),
        'machine_profile': profile, 'implementation': batch['implementation'],
        'collection_observations': {'before': batch['before'], 'after': batch['after']},
        'measurement_producers': batch['producer_inputs'], 'runs': runs,
        'interpretation': {
            'runtime': 'Native complete serialized operations; initialization and first calls are retained separately. Python orchestrates and audits, outside timed arithmetic.',
            'comparison': 'Compare observations only under matching machine, workload, measurement and implementation-class conditions. Different machines remain separate results; no universal timing normalization is applied.',
            'quality': 'A common native procedure does not certify equal optimization effort, best-known implementation speed, correctness, security or side-channel resistance.',
            'uncertainty': 'Raw samples, per-worker results, quartiles and unsuccessful attempts are retained. Sample spread is not a confidence interval or worst-case bound.',
            'memory': 'Process RSS and optional instrumented heap/stack are separate quantities. Omitted or failed instruments stay explicit; no invented total-RAM number.',
            'host': profile['scope']}}
    write(out/'measurement-settings.json', settings)
    esc = lambda value: html.escape(str(value), quote=True)
    block = lambda value: '<pre>' + esc(json.dumps(value, indent=2, sort_keys=True)) + '</pre>'
    env = profile['machine']['environment']
    facts = [('Reference machine', profile['name']), ('Machine profile SHA-256', profile['sha256']),
             ('CPU', env.get('cpu', 'Not recorded')), ('Architecture', env.get('architecture', 'Not recorded')),
             ('OS / kernel', str(env.get('os')) + ' / ' + str(env.get('os_release'))),
             ('CPU affinity', env.get('cpu_affinity')), ('Frequency control', env.get('frequency_control')),
             ('Background-load isolation', env.get('background_load')), ('Timer', env.get('clock')),
             ('RSS instrument', env.get('rss_method'))]
    document = '''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Crucible · Machine and measurement settings</title><style>
body{margin:0;background:#f6f5ef;color:#202d34;font:16px/1.55 system-ui,sans-serif}main{max-width:960px;margin:auto;padding:28px 20px}h1{font-size:30px;line-height:1.2}h2{font-size:21px;margin-top:28px}a{color:#176a84}dt{font-weight:650;margin-top:12px}dd{margin:3px 0;overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#fff;padding:15px;font-size:12px;border:1px solid #d9dedb;border-radius:6px}table{width:100%;border-collapse:collapse;font-size:13px}td,th{text-align:left;padding:10px 8px;border-bottom:1px solid #d9dedb;overflow-wrap:anywhere}details{margin:16px 0}summary{cursor:pointer}.table-wrap{overflow:auto}code{overflow-wrap:anywhere}</style><main>
<a href="dashboard.html">Resource graphs</a><h1>Machine &amp; measurement settings</h1>
<p>This report describes the retained experiment. Opening or rebuilding it runs no scheme code and does not create fresh measurements.</p>
<p><a href="measurement-settings.json">Complete settings and per-configuration builds (JSON)</a> · <a href="batch.json">Collection history</a></p>'''
    document += '<dl>' + ''.join('<dt>' + esc(k) + '</dt><dd>' + esc(v) + '</dd>' for k, v in facts) + '</dl>'
    document += '<h2>Physical host and virtualization</h2>' + block(profile['physical_host'])
    document += '<p>' + esc(profile['scope']) + '</p>'
    document += '<h2>Procedure</h2>' + block(profile['policy'])
    document += ''.join('<p>' + esc(value) + '</p>' for value in settings['interpretation'].values())
    document += '<h2>Implementation</h2><p>' + esc(batch['implementation']['backend']['label']) + '</p>'
    document += '<details><summary>Source identities and complete machine/toolchain settings</summary>' + block({'implementation':batch['implementation'], 'machine':profile['machine'], 'memory':profile.get('memory')}) + '</details>'
    document += '<h2>Retained observations</h2><div class="table-wrap"><table><thead><tr><th>Configuration</th><th>Original collection (UTC)</th><th>Outcome</th><th>Raw evidence</th></tr></thead><tbody>'
    for row in runs:
        native = row['native']
        link = '<a href="' + esc(native['receipt']) + '">Native receipt</a>' if native else 'Unavailable'
        document += '<tr><td>' + esc(row['alias']) + '</td><td>' + esc(row['started_utc']) + '</td><td>' + esc(row['status']) + (' · reused' if row['reused'] else '') + '</td><td>' + link + '</td></tr>'
    document += '</tbody></table></div></main></html>\n'
    with (out/'measurement-settings.html').open('x') as stream: stream.write(document)
    return {'document':'measurement-settings.html', 'data':'measurement-settings.json',
            'sha256':sha(out/'measurement-settings.json'), 'machine_profile_sha256':profile['sha256']}


def render(out):
    """Project already audited per-configuration bundles into one scheme view."""
    out = Path(out); batch = c.read(out/"batch.json")
    settings = measurement_settings(out, batch)
    context = {"format":"crucible-platform-context-v1", "reference_profile":batch["profile"]}
    write(out/"platform.json",context)
    selection = {"definition":batch["definition"], "configurations":[r["configuration"] for r in batch["requests"]],
        "route":batch["route"],"implementations":[batch["implementation"]],"default":batch["implementation"]["id"],
        "definition_path":"declaration/definition.json"}
    declaration = out/"declaration"; declaration.mkdir()
    write(declaration/"definition.json", batch["definition"])
    # Retain specification for the dashboard's source link.
    spec = batch["definition"]["specification_source"]
    source = out/batch["entries"][0]["bundle"]/"declaration"/spec
    target = declaration/spec; target.parent.mkdir(parents=True,exist_ok=True); shutil.copyfile(source,target)
    projection.build(out,selections=[selection],evidence_root=out,link_root=out,
                     metadata={"link_mode":"relative","measurement_settings":settings,"reference_batch":{
                         "record":"batch.json","sha256":sha(out/"batch.json"),
                         "profile_sha256":batch["profile"]["sha256"],"status":batch["status"],
                         "entries":[{"configuration":entry["configuration"],"reused":entry["reused"],
                             "original_started_utc":entry["history"][-1]["started_utc"],
                             "selected_attempt":entry["selected_attempt"],"bundle":entry["bundle"]}
                             for entry in batch["entries"]]}})
    dashboard.render(out/"resources.json",out/"dashboard.html")
    write(out/"inventory.json",file_inventory(out))
    return {"output":str(out),"dashboard":str(out/"dashboard.html"),"status":batch["status"],
        "measured":sum(not x["reused"] for x in batch["entries"]),"reused":sum(x["reused"] for x in batch["entries"]),
        "profile_sha256":batch["profile"]["sha256"],"elapsed_ns":batch["elapsed_ns"]}


def rebuild(source, output):
    """Re-render retained evidence on any supported reader host, without a worker."""
    source = Path(source).resolve(); out = Path(output).resolve()
    verify_inventory(source,c.read(source/"inventory.json"))
    batch = c.read(source/"batch.json")
    if batch.get("format") != FORMAT or batch.get("status") not in ("complete","incomplete"):
        raise ValueError("Reference report requires a finished batch")
    expected = [row["configuration"]["id"] for row in batch["requests"]]
    if [row["configuration"] for row in batch["entries"]] != expected:
        raise ValueError("Reference batch lacks its complete planned selection")
    out.mkdir(parents=True,exist_ok=False)
    for entry in batch["entries"]:
        name = f"runs/{entry['configuration']}"
        if entry["bundle"] != name or not implementations.SHA.fullmatch(entry["configuration"]):
            raise ValueError("Reference entry refers to another configuration")
        workflow.rebuild(source/name,out/name)
    write(out/"batch.json",batch)
    result=render(out)
    # Counts/times in the frozen batch describe the original experiment, not
    # this read-only invocation. Do not report them as newly executed work.
    original={name:result.pop(name) for name in ("measured","reused","elapsed_ns")}
    return {**result,"mode":"report-only","measurements_executed":0,"original_batch":original}
