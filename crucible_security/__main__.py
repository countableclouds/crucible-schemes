"""python3 -m crucible_security: inspect, build and package; never submit or deploy."""
import argparse
import json
from pathlib import Path

from crucible_schemes import catalogue as c
from . import cat, model, proposals, ram, report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    commands=parser.add_subparsers(dest="command",required=True)
    model_command=commands.add_parser("model");model_command.add_argument("--model",choices=("ram","circuit"),default="ram")
    validate_command=commands.add_parser("validate");validate_command.add_argument("--model",choices=("ram","circuit"),default="ram")
    build=commands.add_parser("build");build.add_argument("--output",type=Path,required=True);build.add_argument("--model",choices=("ram","circuit"),default="ram")
    evidence=commands.add_parser("build-evidence");evidence.add_argument("--output",type=Path,required=True)
    commands.add_parser("cat-compatibility")
    check=commands.add_parser("check");check.add_argument("record",type=Path)
    convert=commands.add_parser("convert-circuit");convert.add_argument("record",type=Path);convert.add_argument("--output",type=Path,required=True)
    compare=commands.add_parser("compare");compare.add_argument("left",type=Path);compare.add_argument("right",type=Path)
    bundle=commands.add_parser("proposal-bundle");bundle.add_argument("scheme");bundle.add_argument("--release")
    bundle.add_argument("--specification");bundle.add_argument("--implementation");bundle.add_argument("--note",action="append",default=[]);bundle.add_argument("--output",type=Path,required=True)
    audit=commands.add_parser("check-proposal-bundle");audit.add_argument("bundle",type=Path)
    export=commands.add_parser("export-proposal");export.add_argument("bundle");export.add_argument("--repository",required=True);export.add_argument("--commit",required=True);export.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    try:
        if args.command=="model": result={"model":model.profile(args.model),"sha256":c.digest(model.profile(args.model))}
        elif args.command=="validate": result=report.project(model_name=args.model)["summary"]
        elif args.command=="build": result=report.build(args.output,model_name=args.model)
        elif args.command=="build-evidence": result=cat.build_report(args.output)
        elif args.command=="cat-compatibility": result=cat.compatibility()
        elif args.command=="check": result=model.validate(c.read(args.record))
        elif args.command=="convert-circuit":
            value=ram.from_circuit(c.read(args.record));args.output.parent.mkdir(parents=True,exist_ok=True)
            with args.output.open("x") as stream:json.dump(value,stream,indent=2,sort_keys=True);stream.write("\n")
            result={"output":str(args.output),**model.validate(value)}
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
