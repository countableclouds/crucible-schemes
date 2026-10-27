#!/usr/bin/env python3
"""Create a portable four-view dashboard from an audited resource projection."""
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from crucible_schemes.dashboard import render


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resources",type=Path,default=ROOT/"reports/resources.json")
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(render(args.resources,args.output)))


if __name__=="__main__":main()
