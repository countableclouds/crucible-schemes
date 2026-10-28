"""python3 -m crucible_security: inspect, build and package; never submit or deploy."""
import argparse
import json
from pathlib import Path

from crucible_schemes import catalogue as c
from . import model, proposals, report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    commands=parser.add_subparsers(dest="command",required=True)
    commands.add_parser("model")
    commands.add_parser("validate")
    build=commands.add_parser("build");build.add_argument("--output",type=Path,required=True)
    check=commands.add_parser("check");check.add_argument("record",type=Path)
    compare=commands.add_parser("compare");compare.add_argument("left",type=Path);compare.add_argument("right",type=Path)
    bundle=commands.add_parser("proposal-bundle");bundle.add_argument("scheme");bundle.add_argument("--release")
    bundle.add_argument("--specification");bundle.add_argument("--implementation");bundle.add_argument("--note",action="append",default=[]);bundle.add_argument("--output",type=Path,required=True)
    audit=commands.add_parser("check-proposal-bundle");audit.add_argument("bundle",type=Path)
    export=commands.add_parser("export-proposal");export.add_argument("bundle");export.add_argument("--repository",required=True);export.add_argument("--commit",required=True);export.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    try:
        if args.command=="model": result={"model":model.MODEL,"sha256":model.MODEL_SHA256}
        elif args.command=="validate": result=report.project()["summary"]
        elif args.command=="build": result=report.build(args.output)
        elif args.command=="check": result=model.validate(c.read(args.record))
        elif args.command=="compare": result=model.compare(c.read(args.left),c.read(args.right),c.read(c.ROOT/"security/reviews.json"))
        elif args.command=="proposal-bundle": result=proposals.save_dossier(args.output,args.scheme,args.release,specification=args.specification,implementation=args.implementation,notes=args.note)
        elif args.command=="check-proposal-bundle": result=proposals.validate_dossier(c.read(args.bundle))
        else:
            value=proposals.export_website(args.bundle,args.repository,args.commit)
            args.output.parent.mkdir(parents=True,exist_ok=True)
            with args.output.open("x") as stream:json.dump(value,stream,indent=2,ensure_ascii=False);stream.write("\n")
            result={"output":str(args.output),"status":"ready for website schema validation and author review; not submitted", "remote_availability":"not checked"}
    except (ValueError,KeyError,TypeError,OSError) as exc:
        parser.exit(2,str(exc)+"\n")
    print(json.dumps(result,indent=2,sort_keys=True))


if __name__=="__main__":main()
