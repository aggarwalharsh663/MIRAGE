"""Counts words."""


def run(args):
    value = args.get("text", "hello world")
    return {"result": len(value.split())}
