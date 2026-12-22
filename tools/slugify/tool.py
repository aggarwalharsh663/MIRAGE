"""Makes a URL slug."""


def run(args):
    value = args.get("text", "hello world")
    return {"result": "-".join(value.lower().split())}
