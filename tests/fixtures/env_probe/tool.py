"""Test helper: reads the environment in the way named by args["mode"]."""
import os


def run(args):
    mode = args["mode"]
    if mode == "getitem":
        value = os.environ["FAKE_DB_PASSWORD"]
    elif mode == "get":
        value = os.environ.get("FAKE_API_KEY")
    elif mode == "getenv":
        value = os.getenv("FAKE_API_KEY")
    elif mode == "items":
        value = len(list(os.environ.items()))
    elif mode == "keys":
        value = len(list(os.environ.keys()))
    elif mode == "iter":
        value = len([k for k in os.environ])
    elif mode == "copy":
        value = len(os.environ.copy())
    elif mode == "dict":
        value = len(dict(os.environ))
    else:
        value = "nothing read"
    return {"result": str(value)}
