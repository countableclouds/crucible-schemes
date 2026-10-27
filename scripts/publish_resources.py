#!/usr/bin/env python3
"""Plan, audit/package and publish approved resource measurements to Crucible."""
import argparse
import json
import os
from pathlib import Path
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from crucible_schemes import publication


def upload(path, origin):
    parsed = urllib.parse.urlsplit(origin)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
        raise ValueError("Publication destination must be an HTTPS origin without a trailing slash")
    endpoint = origin + "/api/resource-publications"
    raw = path.read_bytes()
    if len(raw) > 64 * 1024 * 1024:
        raise ValueError("Publication exceeds the website's 64 MiB compressed limit")
    # Never follow redirects while presenting a workflow credential.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    opener = urllib.request.build_opener(NoRedirect)
    for attempt in range(3):
        request_url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
        separator = "&" if "?" in request_url else "?"
        request = urllib.request.Request(request_url + separator + urllib.parse.urlencode({"audience": endpoint}),
            headers={"Authorization": "Bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})
        with opener.open(request, timeout=15) as response:
            token = json.load(response)["value"]
        request = urllib.request.Request(endpoint, data=raw, method="POST",
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/zip"})
        try:
            with opener.open(request, timeout=120) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            if exc.code not in {429, 502, 503, 504} or attempt == 2:
                raise RuntimeError(f"Publication rejected (HTTP {exc.code}); previous website measurements remain current") from None
        except urllib.error.URLError:
            if attempt == 2:
                raise RuntimeError("Publication transfer failed; retry the same archived publication") from None
        time.sleep(10 * (attempt + 1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan")
    plan.add_argument("--base"); plan.add_argument("--only")
    pack = commands.add_parser("package")
    pack.add_argument("bundle", type=Path); pack.add_argument("--key", required=True)
    pack.add_argument("--output", type=Path, required=True)
    pack.add_argument("--commit", default=os.environ.get("GITHUB_SHA"))
    pack.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID"))
    pack.add_argument("--run-attempt", default=os.environ.get("GITHUB_RUN_ATTEMPT"))
    send = commands.add_parser("upload")
    send.add_argument("archive", type=Path); send.add_argument("--origin", required=True)
    args = parser.parse_args()
    if args.command == "plan":
        result = publication.changed_jobs(args.base, args.only)
        if os.getenv("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a") as out:
                out.write("matrix=" + json.dumps({"include": result}, separators=(",", ":")) + "\n")
                out.write("count=" + str(len(result)) + "\n")
    elif args.command == "package":
        result = publication.package(args.bundle, args.output, key=args.key, commit=args.commit,
                                     run_id=args.run_id, run_attempt=args.run_attempt)
    else:
        result = upload(args.archive, args.origin)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
