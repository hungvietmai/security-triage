"""Rule G7's evaluator (CWE-1471): edge cases the composite tests cannot show economically.

The messages are those the project's query wrote on Hono before and after the fix of
GHSA-4h7h-rv7c-7m2v (fixtures/hono-interpretation-pairs.json). What must hold:
- the SARIF escaping of `[` and `]` is undone without touching the description's own escapes;
- a skip-gate recognises a value when its skip condition is false; a reject-gate when its reject
  condition holds, with other tests fixed only inside `and` chains;
- only "gate does not recognise, reader accepts" is a witness; the reverse is listed, not counted;
- constructs the evaluator does not model are undetermined, never guessed;
- on Hono, the advisory's classes (A1, A2) separate the snapshots before and after the fix.
"""

import json
from pathlib import Path

import pytest

from app.triage.parser_differential import (
    Pair,
    Reader,
    Undetermined,
    _compile,
    _parse_sexpr,
    _unescape_outside,
    crosscheck,
    gate_recognises,
    parse_pair,
    probes,
    reader_accepts,
)

MESSAGES = json.loads(
    (Path(__file__).parent / "fixtures" / "hono-interpretation-pairs.json").read_text(
        encoding="utf-8"
    )
)["messages"]
ESSENCE = _parse_sexpr('(eq "multipart/form-data" (lower (trim (index 0 (split ";" (ct))))))', 0)[0]


def test_sarif_escaping_is_undone_only_outside_the_descriptions_escapes():
    assert _unescape_outside(r"a\[b\]=(eq \"x\" (ct))") == 'a[b]=(eq \\"x\\" (ct))'
    # Inside a string: \\ stays an escaped backslash, \[ is the message escaping.
    assert _unescape_outside(r'(test "\\\[a\]" "" (ct))') == r'(test "\\[a]" "" (ct))'
    node, _ = _parse_sexpr(_unescape_outside(r'(test "^\\s\[x\]$" "i" (ct))'), 0)
    assert node == ("test", r"^\s[x]$", "i", ("ct",))


def test_the_hono_messages_parse_into_a_gate_and_three_readers():
    pair = parse_pair(MESSAGES["pre-validator"])
    assert pair.role == "skip-gate"
    assert [r.at for r in pair.readers] == [
        "src/middleware/method-override/index.ts:74",
        "src/middleware/method-override/index.ts:92",
        "src/utils/body.ts:111",
    ]
    assert pair.readers[2].media == ("application/x-www-form-urlencoded", "multipart/form-data")
    regex = pair.gate[2][1][1]
    source = r"""^multipart\/form-data(;\s?boundary=[a-zA-Z0-9'"()+_,\-./:=?]+)?$"""
    assert regex == ("test", source, "i", ("ct",))
    assert parse_pair(MESSAGES["pre-csrf"]).role == "reject-gate"


def test_the_probe_set_is_fixed_per_media_type():
    values = probes("multipart/form-data")
    assert len(values) == 22
    assert [c for c, _ in values].count("A1") == 3 and [c for c, _ in values].count("M1") == 4
    assert all(v.startswith("multipart/form-data") or v.startswith("MULTIPART") for _, v in values)
    assert probes("application/json")[1] == ("A0", "application/json; charset=utf-8")


def test_a_skip_gate_recognises_a_value_when_it_does_not_skip():
    gate = _parse_sexpr('(or (not (present (ct))) (not (test "^a\\\\/b$" "" (ct))))', 0)[0]
    assert gate_recognises("skip-gate", gate, "a/b")
    assert not gate_recognises("skip-gate", gate, "a/b; x=1")


def test_a_reject_gate_fixes_other_tests_only_inside_and_chains():
    inside = _parse_sexpr('(and (other) (eq "a/b" (ct)))', 0)[0]
    assert gate_recognises("reject-gate", inside, "a/b")
    assert not gate_recognises("reject-gate", inside, "a/c")
    for text in ('(or (other) (eq "a/b" (ct)))', '(and (not (other)) (eq "a/b" (ct)))'):
        with pytest.raises(Undetermined):
            gate_recognises("reject-gate", _parse_sexpr(text, 0)[0], "a/b")
    # A skip-gate with any other test is undetermined: which way it goes is unknown.
    with pytest.raises(Undetermined):
        gate_recognises("skip-gate", inside, "a/b")


@pytest.mark.parametrize(
    ("source", "flags"),
    [
        ("^a(?<n>b)$", ""),
        ("(?<=a)b", ""),
        ("^(a)\\1$", ""),
        ("^\\p{L}$", ""),
        ("^a$", "g"),
        ("^a$", "u"),
        ("[]", ""),
        ("(", ""),
    ],
)
def test_regular_expressions_outside_the_model_are_undetermined(source, flags):
    with pytest.raises(Undetermined):
        _compile(source, flags)


def test_a_witness_needs_the_gate_to_miss_what_a_reader_accepts():
    exact = _parse_sexpr('(and (other) (eq "multipart/form-data" (ct)))', 0)[0]
    lenient = _parse_sexpr('(and (other) (starts "multipart/form-data" (lower (ct))))', 0)[0]
    reader = Reader("r.js:1", ("multipart/form-data",), ESSENCE)
    strict = crosscheck(Pair("reject-gate", exact, (reader,)))
    assert strict["outcome"] == "inconsistent" and "A0" in strict["classes"]
    # The lenient gate recognises a superset of what the reader accepts: the reverse cases only.
    loose = crosscheck(Pair("reject-gate", lenient, (reader,)))
    assert loose["outcome"] == "consistent" and loose["witnesses"] == []
    assert {r["class"] for r in loose["reverse"]} == {"M1"}


def test_an_undetermined_reader_keeps_the_pair_unless_another_reader_disagrees():
    gate = _parse_sexpr('(and (other) (starts "multipart/form-data" (lower (ct))))', 0)[0]
    unknown = Reader("u.js:1", ("multipart/form-data",), ("unknown",))
    alone = crosscheck(Pair("reject-gate", gate, (unknown,)))
    assert alone["outcome"] == "undetermined" and alone["probes_evaluated"] == 0
    strict = _parse_sexpr('(and (other) (eq "multipart/form-data" (ct)))', 0)[0]
    reader = Reader("r.js:1", ("multipart/form-data",), ESSENCE)
    mixed = crosscheck(Pair("reject-gate", strict, (unknown, reader)))
    assert mixed["outcome"] == "inconsistent" and mixed["undetermined"]


def test_the_hono_fix_removes_the_advisorys_classes_and_only_those():
    before = crosscheck(parse_pair(MESSAGES["pre-validator"]))
    after = crosscheck(parse_pair(MESSAGES["post-validator"]))
    assert before["outcome"] == after["outcome"] == "inconsistent"
    assert {"A1", "A2"} <= set(before["classes"])
    assert not {"A0", "A1", "A2"} & set(after["classes"])
    # What remains after the fix is outside the advisory: the same classes before and after.
    assert set(after["classes"]) == set(before["classes"]) - {"A1", "A2"}
    for name in ("pre-csrf", "post-csrf"):
        result = crosscheck(parse_pair(MESSAGES[name]))
        assert result["outcome"] == "consistent" and result["probes_evaluated"] == 88


def test_reader_accepts_reads_the_essence_like_the_hono_reader():
    assert reader_accepts(ESSENCE, "Multipart/Form-Data ; boundary=x")
    assert not reader_accepts(ESSENCE, "multipart/form-data boundary=x")
