"""Cleans extra spaces and title-cases text."""
def run(args):
    text = " ".join(args.get("text", "").split())
    return {"result": text.title()}
