"""Converts Celsius to Fahrenheit."""


def run(args):
    value = args.get("celsius", "25")
    return {"result": float(value) * 9 / 5 + 32}
