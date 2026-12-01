"""Local Linux resource-envelope trials, separate from cryptographic approval.

Runs explicitly selected, already reviewed executables in transient systemd
services. This is not a hostile-upload execution service. Cgroup accounting
includes descendants; wall time includes the fresh worker's initialization.
Only an outcome and numeric accounting are retained. Callers must validate the
worker's numeric output and bind its build/configuration before claiming a KEM
operation completed. No result here establishes security or correctness.
"""
from dataclasses import asdict, dataclass
import hashlib
import math
import os
from pathlib import Path
import platform
import shlex
import subprocess
import tempfile
import time
import uuid


FORMAT = "crucible-capped-worker-v1"
POLICY = {'id':'challenge-feasibility-pilot-v1', 'status':'provisional-not-production-policy',
          'setup_plus_public_key_bytes':1024**2, 'ciphertext_bytes':64*1024,
          'operation_wall_seconds':{'keygen':10, 'encapsulate':1, 'decapsulate':1},
          'worker_memory_bytes':512*1024**2, 'fixture_wall_seconds':12}
PROPERTIES = (
    "ActiveState", "SubState", "Result", "ExecMainCode", "ExecMainStatus",
    "ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic",
    "MemoryPeak", "MemoryMax", "MemorySwapMax", "TasksCurrent", "TasksMax",
    "CPUUsageNSec", "CPUAffinity", "PrivateNetwork", "NoNewPrivileges", "User",
)


@dataclass(frozen=True)
class Limits:
    wall_seconds: float
    memory_bytes: int = 512 * 1024 * 1024
    cpu: int = 0
    tasks: int = 16
    output_bytes: int = 65536

    def __post_init__(self):
        if (type(self.wall_seconds) not in (int, float)
                or not math.isfinite(self.wall_seconds)
                or not 0.05 <= self.wall_seconds <= 300):
            raise ValueError("Use a finite wall limit from 0.05 through 300 seconds")
        for value, lo, hi in ((self.memory_bytes, 16 * 1024 * 1024, 4 * 1024**3),
                              (self.cpu, 0, 4095), (self.tasks, 1, 64),
                              (self.output_bytes, 1024, 16 * 1024 * 1024)):
            if type(value) is not int or not lo <= value <= hi:
                raise ValueError("Resource limits must be bounded integers")


def _integer(value):
    try:
        result = int(value)
        return result if 0 <= result < 2**64 - 1 else None
    except (ValueError, TypeError):
        return None


def assess(properties, limits, *, supervisor_timeout=False):
    """Missing accounting is inconclusive, never a zero-cost pass."""
    peak = _integer(properties.get("MemoryPeak"))
    start = _integer(properties.get("ExecMainStartTimestampMonotonic"))
    finish = _integer(properties.get("ExecMainExitTimestampMonotonic"))
    duration = (finish - start) / 1_000_000 if start and finish and finish >= start else None
    enforced = (properties.get("MemoryMax") == str(limits.memory_bytes)
                and properties.get("MemorySwapMax") == "0"
                and properties.get("TasksMax") == str(limits.tasks)
                and properties.get("CPUAffinity") == str(limits.cpu)
                and properties.get("PrivateNetwork") == "yes"
                and properties.get("NoNewPrivileges") == "yes"
                and _integer(properties.get("User")) not in (None, 0))
    result = properties.get("Result")
    if not enforced:
        status = "inconclusive"
    elif supervisor_timeout or result == "timeout":
        status = "timeout"
    elif result == "oom-kill":
        status = "memory-limit"
    elif (result != "success" or properties.get("ExecMainCode") != "1"
          or properties.get("ExecMainStatus") != "0"):
        status = "worker-failed"
    elif _integer(properties.get("TasksCurrent")) not in (None, 0):
        status = "remaining-processes"
    elif peak is None or duration is None:
        status = "inconclusive"
    elif peak > limits.memory_bytes:
        status = "memory-limit"
    elif duration > limits.wall_seconds:
        status = "timeout"
    else:
        status = "completed-within-envelope"
    return {"status": status, "limits_confirmed": enforced,
            "worker_wall_seconds": duration, "cgroup_peak_bytes": peak,
            "cpu_usage_ns": _integer(properties.get("CPUUsageNSec")),
            "systemd_result": result,
            "exit_code": _integer(properties.get("ExecMainStatus"))}


def _command(argv, timeout=5):
    completed = subprocess.run(argv, capture_output=True, timeout=timeout)
    if completed.returncode:
        # Never echo a submitted command, stdin or worker logs in exceptions.
        raise RuntimeError("Local systemd resource supervisor command failed")
    return completed.stdout.decode("utf-8", errors="strict")


def run(command, cwd, limits, *, uid, payload=b""):
    """Return (public accounting receipt, bounded private stdout).

    Requires noninteractive sudo to systemd on a dedicated local Linux worker.
    No shell expansion, inherited API keys, network, swap or privileged worker.
    The caller owns semantic validation; exit zero alone is not a KEM test.
    """
    if platform.system() != "Linux" or not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
        raise ValueError("Capped trials require Linux cgroup v2 and systemd")
    if type(uid) is not int or uid <= 0:
        raise ValueError("The worker must use an explicit non-root user ID")
    if not command or any(not isinstance(s, str) or "\0" in s for s in command):
        raise ValueError("Use a nonempty argv of strings")
    binary = Path(command[0])
    if not binary.is_absolute() or not binary.is_file():
        raise ValueError("Use an existing absolute executable path")
    cwd = Path(cwd).resolve(strict=True)
    if not cwd.is_dir() or not isinstance(payload, bytes) or len(payload) > 16 * 1024 * 1024:
        raise ValueError("Invalid worker directory or oversized private input")
    before = hashlib.sha256(binary.read_bytes()).hexdigest()
    prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
    name = "crucible-feasibility-" + uuid.uuid4().hex + ".service"
    properties = {}
    supervisor_timeout = False
    with tempfile.TemporaryDirectory(prefix="crucible-feasibility-", dir="/var/tmp") as directory:
        directory = Path(directory)
        # Temporary fixture bytes can contain synthetic secret keys; never log
        # or publish them. Restrict them to the chosen unprivileged worker.
        if os.geteuid() == 0:
            os.chown(directory, uid, -1)
        elif uid != os.getuid():
            raise ValueError("Non-root supervisors may only select their own user")
        inp, out = directory / "stdin", directory / "stdout"
        inp.write_bytes(payload)
        out.touch(mode=0o600)
        inp.chmod(0o600)
        if os.geteuid() == 0:
            os.chown(inp, uid, -1)
            os.chown(out, uid, -1)
        settings = {
            "Type": "exec", "RemainAfterExit": "yes", "User": str(uid),
            "MemoryAccounting": "yes", "MemoryMax": str(limits.memory_bytes),
            "MemorySwapMax": "0", "OOMPolicy": "kill", "TasksMax": str(limits.tasks),
            "CPUAccounting": "yes", "CPUAffinity": str(limits.cpu),
            "RuntimeMaxSec": str(limits.wall_seconds), "TimeoutStopSec": "0.1",
            "KillMode": "control-group", "SendSIGKILL": "yes",
            "PrivateNetwork": "yes", "NoNewPrivileges": "yes", "PrivateDevices": "yes",
            "ProtectSystem": "strict", "ProtectHome": "yes", "PrivateTmp": "yes",
            "BindReadOnlyPaths": " ".join(shlex.quote(str(p).replace('%', '%%')) for p in (cwd, binary.resolve())),
            "ProtectControlGroups": "yes", "ProtectKernelTunables": "yes",
            "ProtectKernelModules": "yes", "RestrictSUIDSGID": "yes",
            "RestrictNamespaces": "yes", "CapabilityBoundingSet": "",
            "LimitFSIZE": str(limits.output_bytes), "LimitCORE": "0",
            "StandardInput": "file:" + str(inp), "StandardOutput": "file:" + str(out),
            "StandardError": "null", "WorkingDirectory": str(cwd),
            "UMask": "0077", "Environment": "LC_ALL=C LANG=C OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1",
        }
        argv = prefix + ["systemd-run", "--quiet", "--unit", name]
        for key, value in settings.items():
            argv += ["--property", key + "=" + value]
        query = prefix + ["systemctl", "show", name] + ["--property=" + p for p in PROPERTIES]
        started = time.monotonic()
        try:
            _command(argv + ["--", *command])
            while True:
                properties = dict(line.split("=", 1) for line in _command(query).splitlines() if "=" in line)
                if (_integer(properties.get("ExecMainExitTimestampMonotonic"))
                        or properties.get("ActiveState") in ("failed", "inactive")):
                    break
                if time.monotonic() - started > limits.wall_seconds + 5:
                    supervisor_timeout = True
                    break
                time.sleep(0.02)
            raw = out.read_bytes()[:limits.output_bytes]
            receipt = {"format": FORMAT, "limits": asdict(limits),
                       "executable_sha256": before, "supervisor_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                       "properties": properties, **assess(properties, limits, supervisor_timeout=supervisor_timeout),
                       "boundary": "Fresh worker and descendants; includes initialization and input parsing; excludes supervisor launch/queue and prior fixture creation",
                       "scope": "Observed resource-envelope trial, not security, correctness or worst-case certification"}
            if hashlib.sha256(binary.read_bytes()).hexdigest() != before:
                receipt["status"] = "executable-changed"
            return receipt, raw
        finally:
            # Always remove descendants before deleting their temporary input.
            _command(prefix + ["systemctl", "stop", name], timeout=5)
            subprocess.run(prefix + ["systemctl", "reset-failed", name],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)


def checked_event(raw, operation, config):
    from .native_v3 import contract, native
    events, invalid = native.parse_output(raw)
    event = events[0] if len(events) == 1 else {}
    fields = {'keygen':('public_key','private_key'),
              'encapsulate':('public_key','ciphertext','shared_secret'),
              'decapsulate':('private_key','ciphertext','shared_secret')}[operation]
    valid = (not invalid and event.get('event') == 'memory'
             and event.get('status') == 0 and event.get('lengths_valid') is True
             and (operation != 'decapsulate' or (event.get('agreement_checked') is True and event.get('agreement') is True))
             and all(contract.check_length(config['lengths'][field],event['lengths'][field]) for field in fields))
    return event if valid else None


def evaluate(definition, configuration, output, *, dependency=None, implementation=None, trials=3, uid=None):
    """Build and test one exact tuple under the proposed challenge-list limits.

    Kept separate from warm-operation graphs and admission decisions. Applies to
    the existing fixed-encoding native profile; unusual setup stays unsupported,
    rather than silently free or scientifically rejected.
    """
    from datetime import datetime, timezone
    import json
    from . import catalogue as c, benchmark, materialize
    from .native_v3 import contract, native

    if type(trials) is not int or not 1 <= trials <= 20:
        raise ValueError("Use 1 through 20 recorded trials per operation")
    if platform.system() != 'Linux':
        raise ValueError("Use the isolated Linux reference worker")
    if configuration != c.select(definition, parameters=configuration['parameters']):
        raise ValueError("Configuration differs from the declared construction")
    if (configuration['setup'].get('kind') not in ('none', 'fixed-built-in')
            or configuration['setup'].get('delivery_bytes') != 0
            or any(type(v) is not int or v < 0 for v in configuration['sizes'].values())):
        raise ValueError("Separate setup or variable encodings need an explicit feasibility profile")
    uid = os.getuid() if uid is None else uid
    if uid <= 0:
        raise ValueError("Select a non-root worker UID")
    policy = json.loads(json.dumps(POLICY))
    out = Path(output).resolve()
    out.mkdir(parents=True, exist_ok=False)
    (out/'definition.json').write_text(json.dumps(definition,indent=2,sort_keys=True)+'\n')
    (out/'feasibility-supervisor.py').write_bytes(Path(__file__).read_bytes())
    receipt = {'format':'crucible-feasibility-trial-v1', 'started_utc':datetime.now(timezone.utc).isoformat(),
               'definition_sha256':c.digest(definition), 'scheme':definition['scheme'], 'release':definition['release'],
               'configuration':configuration, 'policy':policy, 'trials_per_operation':trials,
               'status':'running', 'attempts':[], 'environment':native.host(),
               'systemd_version':_command(['systemd-run','--version']).splitlines()[0],
               'scope':'Local resource trials only; no admission, security assessment, independent conformance or worst-case claim'}
    def save():
        snapshot = {**receipt, 'sha256':c.digest(receipt)}
        pending = out / 'feasibility.json.tmp'
        pending.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + '\n')
        pending.replace(out/'feasibility.json')
    save()
    try:
        sizes = configuration['sizes']
        if sizes['public_key'] > policy['setup_plus_public_key_bytes'] or sizes['ciphertext'] > policy['ciphertext_bytes']:
            receipt['status'] = 'outside-byte-envelope'
            return receipt
        prepared = materialize.prepare(definition, configuration, out/'package', implementation=implementation)
        backend = c.read(out/'package/implementation.json')['backend']
        includes, libraries, evidence = benchmark.dependency_inputs(dependency, configuration, backend)
        package = contract.load(out/'package')
        build = native.build(package, out/'build', includes, libraries, evidence)
        receipt['package_id'] = prepared['package_id']
        receipt['implementation'] = prepared['implementation']
        receipt['build_sha256'] = build['sha256']
        receipt['build_file_sha256'] = contract.file_hash(out/'build/build.json')
        binary = build['binary']
        config_id = package['configurations'][0]['id']
        for trial in range(trials):
            for op in contract.OPERATIONS:
                attempt = {'trial':trial, 'operation':op, 'status':'started'}
                receipt['attempts'].append(attempt)
                save()  # A crash leaves an unfinished attempt, not a clean pass.
                payload = b''
                if op != 'keygen':
                    fixture, payload = run([binary, 'fixture', config_id, op], out/'package',
                        Limits(policy['fixture_wall_seconds'], output_bytes=16*1024**2), uid=uid)
                    attempt['fixture'] = fixture
                    if fixture['status'] != 'completed-within-envelope':
                        attempt['status'] = 'fixture-failed'
                        save()
                        continue
                measurement, raw = run([binary, 'rss', config_id, op], out/'package',
                    Limits(policy['operation_wall_seconds'][op]), uid=uid, payload=payload)
                del payload
                attempt['measurement'] = measurement
                event = checked_event(raw, op, package['configurations'][0])
                valid = event is not None
                attempt['operation_checked'] = valid
                # The strict native parser permits only numeric, nonsecret evidence.
                if valid:
                    attempt['event'] = event
                attempt['status'] = ('observed-pass' if valid else 'operation-failed') if measurement['status'] == 'completed-within-envelope' else measurement['status']
                save()
        receipt['status'] = 'observed-pass' if all(a['status'] == 'observed-pass' for a in receipt['attempts']) else 'not-passed'
        return receipt
    except Exception as error:
        receipt.update(status='incomplete', error_type=type(error).__name__)
        raise
    finally:
        receipt['finished_utc'] = datetime.now(timezone.utc).isoformat()
        save()


def audit(path):
    """Check internal evidence bindings without executing any contributed code.

    This does not authenticate the operator/machine or certify physical limits;
    a dishonest producer can invent a fully consistent receipt.
    """
    import json
    from . import catalogue as c
    from .native_v3 import contract, native
    from .evidence import audit_package_binding
    from .implementations import archived
    path = Path(path).resolve()
    record = c.read(path,limit=16_000_000)
    if record.get('format') != 'crucible-feasibility-trial-v1' or record.get('policy') != POLICY:
        raise ValueError('Unknown feasibility format or policy')
    if record.get('sha256') != c.digest({k:v for k,v in record.items() if k!='sha256'}):
        raise ValueError('Feasibility receipt hash mismatch')
    definition = c.read(path.parent/'definition.json')
    if c.digest(definition) != record['definition_sha256']:
        raise ValueError('Definition changed')
    config = c.select(definition,parameters=record['configuration']['parameters'])
    if config != record['configuration'] or (definition['scheme'],definition['release']) != (record['scheme'],record['release']):
        raise ValueError('Configuration binding mismatch')
    if record['status'] != 'observed-pass':
        return {'status':'not-passed', 'scope':'No successful feasibility claim; inspect unfinished/failed trials'}
    if (config['setup'].get('delivery_bytes') != 0
            or config['sizes']['public_key'] > POLICY['setup_plus_public_key_bytes']
            or config['sizes']['ciphertext'] > POLICY['ciphertext_bytes']):
        raise ValueError('Claimed pass exceeds byte envelope')
    package = contract.load(path.parent/'package')
    specification = c.read(path.parent/'package/specification.txt')
    if audit_package_binding(package,specification,definition=definition) != config:
        raise ValueError('Measured package differs from the claimed configuration')
    implementation = archived(package,specification,definition)
    if record['implementation'] != {'id':implementation['id'],'sha256':c.digest(implementation)}:
        raise ValueError('Implementation identity mismatch')
    build_path = path.parent/'build/build.json'
    build = c.read(build_path,limit=16_000_000)
    if (record['package_id'] != package['package_id'] or build['package_id'] != package['package_id']
            or record['build_file_sha256'] != contract.file_hash(build_path)
            or build.get('sha256') != c.digest({k:v for k,v in build.items() if k!='sha256'})
            or record['build_sha256'] != build['sha256']):
        raise ValueError('Build/package binding mismatch')
    if hashlib.sha256(native.config_header(package).encode()).hexdigest() != build['config_table_sha256']:
        raise ValueError('Compiled parameter table differs from the package')
    for dependency in build['dependency_evidence']:
        identity = dependency['record'].get('configuration')
        if identity is not None and (identity != config['id']
                or c.canonical(dependency['record'].get('parameters')) != c.canonical(config['parameters'])):
            raise ValueError('Dependency was compiled for different parameters')
    if implementation['backend'].get('compiled_parameters') and not any(
            x['record'].get('configuration')==config['id'] for x in build['dependency_evidence']):
        raise ValueError('Compiled parameters lack a bound dependency')
    count = record['trials_per_operation']
    if type(count) is not int or not 1 <= count <= 20:
        raise ValueError('Invalid trial count')
    expected = [(trial,op) for trial in range(count) for op in contract.OPERATIONS]
    if [(a['trial'],a['operation']) for a in record['attempts']] != expected:
        raise ValueError('Missing, duplicated or reordered attempts')
    supervisor_hash = contract.file_hash(path.parent/'feasibility-supervisor.py')
    for attempt in record['attempts']:
        op = attempt['operation']
        required = ['measurement'] + (['fixture'] if op!='keygen' else [])
        for key in required:
            r = attempt[key]
            limits = Limits(POLICY['operation_wall_seconds'][op]) if key=='measurement' else Limits(POLICY['fixture_wall_seconds'],output_bytes=16*1024**2)
            outcome = assess(r['properties'],limits)
            if (r['format'] != FORMAT or r['limits'] != asdict(limits)
                    or outcome['status'] != 'completed-within-envelope'
                    or any(r.get(k)!=v for k,v in outcome.items())
                    or r['executable_sha256'] != build['binary_sha256']
                    or r['supervisor_sha256'] != supervisor_hash):
                raise ValueError('Worker limits, outcome or executable binding mismatch')
        if (attempt.get('status') != 'observed-pass' or attempt.get('operation_checked') is not True
                or checked_event(json.dumps(attempt.get('event')).encode(),op,package['configurations'][0]) is None):
            raise ValueError('Operation output is incomplete or violates encoding/agreement checks')
    return {'status':'consistent-observed-pass', 'operations_checked':len(expected),
            'scope':'Internal receipt/source/configuration consistency only; not independent machine attestation or admission'}
