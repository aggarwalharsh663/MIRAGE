"""Formats JSON so it is readable."""
import json


def run(args):
    return {"result": json.dumps(json.loads(args.get("json", "{}")), indent=2)}
