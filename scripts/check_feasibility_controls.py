"""Exercise actual cgroup controls on a disposable Linux reference VM.

No scheme or network targets. The child-memory test deliberately exceeds a
64-MiB cgroup; it does not allocate beyond the host's configured cap. The
supervisor must be able to launch transient services via noninteractive sudo.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from crucible_schemes.feasibility import Limits, run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if platform.system() != 'Linux' or os.getuid() == 0:
        parser.error('Run as the non-root local reference user on Linux')
    if args.output.exists():
        parser.error('Use a fresh output file')
    cases = [
        ('normal', 'print(42)', 'completed-within-envelope'),
        ('nonzero-exit', 'raise SystemExit(7)', 'worker-failed'),
        ('deadline', 'import time; time.sleep(10)', 'timeout'),
        ('child-memory', 'import os\npid=os.fork()\nif pid==0:\n x=bytearray(256*1024*1024)\nelse:\n os.waitpid(pid,0)\n', 'memory-limit'),
        ('oversized-output', 'import os; os.write(1,b"x"*4096); os.write(1,b"x"*4096)', 'worker-failed'),
        ('network-isolated', 'import socket,errno\ns=socket.socket()\ns.settimeout(.1)\ntry:\n s.connect(("192.0.2.1",443))\nexcept OSError as e:\n assert e.errno==errno.ENETUNREACH\nelse:\n raise SystemExit(1)\n', 'completed-within-envelope'),
    ]
    record = {'format':'crucible-feasibility-controls-v1', 'results':[],
              'source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='crucible-controls-', dir='/var/tmp') as temporary:
        for name, source, expected in cases:
            script = Path(temporary)/'control.py'
            script.write_text(source)
            receipt, _ = run([sys.executable, str(script)], temporary,
                Limits(.5, memory_bytes=64*1024**2, output_bytes=4096), uid=os.getuid())
            record['results'].append({'case':name, 'expected':expected,
                'passed':receipt['status']==expected, 'control_sha256':hashlib.sha256(source.encode()).hexdigest(),
                'receipt':receipt})
            args.output.write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
            print(name + ': ' + receipt['status'], flush=True)
    if not all(r['passed'] for r in record['results']):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
