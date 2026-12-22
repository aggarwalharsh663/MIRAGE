"""Does basic arithmetic."""
import ast
import operator

OPS = {ast.Add: operator.add, ast.Sub: operator.sub,
       ast.Mult: operator.mul, ast.Div: operator.truediv}


def _calc(node):
    """Allow only numbers and + - * / (never use eval)."""
    if isinstance(node, ast.Constant) and type(node.value) in (int, float):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in OPS:
        return OPS[type(node.op)](_calc(node.left), _calc(node.right))
    raise ValueError("only numbers and + - * / are allowed")


def run(args):
    return {"result": _calc(ast.parse(args.get("expression", "0"), mode="eval").body)}
