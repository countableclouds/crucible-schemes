#!/usr/bin/env python3
"""Audit the archived catalogue and export parameter-indexed resource records."""
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from crucible_schemes.projection import build


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=False)
    print(json.dumps(build(args.output)))


if __name__=="__main__":main()
