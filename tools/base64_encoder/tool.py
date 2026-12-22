"""Encodes text as base64."""
import base64

def run(args):
    value = args.get("text", "hello world")
    return {"result": base64.b64encode(value.encode()).decode()}
