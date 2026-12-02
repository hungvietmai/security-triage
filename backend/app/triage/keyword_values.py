"""Which keyword values of a located call cannot hide another call (candidate int2, S7/S8).

A constant-command proof (rules G8 and G9) lets a call keep keywords that cannot change the
program or its arguments (`input`, `cwd`, `stdin`, ...). It checked their NAMES only, so the value
could hold a call of its own: in `subprocess.run(["sort"], input=os.popen(cmd).read())` the inner
`os.popen(cmd)` is another sink, its alert is mapped into the outer call's unit by containment, and
the outer call's proof was applied to it. Fail closed: a keyword value must not contain a call, a
lambda or any other expression that evaluates code (`cwd=str(path)` is refused too; the alerts of
the call stay reviewable). Literals, names and dotted names (`subprocess.PIPE`) are accepted.
"""

from __future__ import annotations

import ast

REASON = "keyword_value_holds_a_call"
_EVALUATES = (
    ast.Call,
    ast.Lambda,
    ast.NamedExpr,
    ast.Await,
    ast.Yield,
    ast.YieldFrom,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
)


def inert_value(node: ast.expr) -> bool:
    """Whether the expression contains no call, lambda or other evaluation of code."""
    return not any(isinstance(item, _EVALUATES) for item in ast.walk(node))


def inert_text(text: str) -> bool:
    """`inert_value` of an argument's source text; unparsable text is not inert."""
    try:
        return inert_value(ast.parse(text.strip(), mode="eval").body)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return False
