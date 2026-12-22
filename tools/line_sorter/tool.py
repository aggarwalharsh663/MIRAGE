"""Sorts lines of text."""


def run(args):
    value = args.get("text", "hello world")
    return {"result": "\n".join(sorted(value.splitlines()))}
