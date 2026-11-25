"""`sql_text_proof`: which SQL texts are proven to hold no data, and why the others are not.

Every case marks with `<<` the string a B608 alert would name. The proof is conservative: a case
under "not proven" must stay unproven even when the text happens to be harmless.
"""

import textwrap

import pytest

from app.triage.sql_text_proof import (
    LITERALS_ONLY,
    NOT_EXECUTED,
    PROOF_VERSION,
    VALUES_NOT_DATA,
    sql_text_proof,
)

MARK = "<<"


def prove(code: str):
    code = textwrap.dedent(code).lstrip("\n")
    lines = code.splitlines()
    for number, text in enumerate(lines, 1):
        if MARK in text:
            column = text.index(MARK) + 1
            lines[number - 1] = text.replace(MARK, "", 1)
            return sql_text_proof("\n".join(lines) + "\n", number, column)
    raise AssertionError("no marker")


PROVEN = {
    "literals concatenated into a call": (
        """
        def f(cur, uid):
            cur.execute(<<"SELECT * FROM t " + "WHERE id = %s", (uid,))
        """,
        LITERALS_ONLY,
    ),
    "percent d is a number": (
        """
        def f(cur, n):
            cur.execute(<<"SELECT * FROM t LIMIT %d" % n)
        """,
        VALUES_NOT_DATA,
    ),
    "int call in an f-string": (
        """
        def f(cur, n):
            cur.execute(f<<"SELECT * FROM t LIMIT {int(n)}")
        """,
        VALUES_NOT_DATA,
    ),
    "len and str of int": (
        """
        def f(cur, xs, n):
            cur.execute(<<"SELECT %s, %s" % (len(xs), str(int(n))))
        """,
        VALUES_NOT_DATA,
    ),
    "placeholder list": (
        """
        def f(cur, ids):
            cur.execute(<<"SELECT * FROM t WHERE id IN (%s)" % ", ".join(["%s"] * len(ids)), ids)
        """,
        VALUES_NOT_DATA,
    ),
    "placeholder generator in format": (
        """
        def f(cur, ids):
            cur.execute(<<"SELECT * FROM t WHERE id IN ({})".format(",".join("?" for _ in ids)))
        """,
        VALUES_NOT_DATA,
    ),
    "module constant": (
        """
        TABLE = "users"

        def f(cur, uid):
            cur.execute(<<"SELECT * FROM %s WHERE id = ?" % TABLE, (uid,))
        """,
        VALUES_NOT_DATA,
    ),
    "local name bound once to a conditional of literals": (
        """
        def f(cur, desc):
            order = "DESC" if desc else "ASC"
            cur.execute(f<<"SELECT * FROM t ORDER BY id {order}")
        """,
        VALUES_NOT_DATA,
    ),
    "text held by one name and only passed to calls": (
        """
        def f(cur, n, uid):
            sql = <<"SELECT * FROM t WHERE a = %d" % n
            sql += " AND b = %s"
            log(sql)
            cur.execute(sql, (uid,))
        """,
        VALUES_NOT_DATA,
    ),
    "collection read once": (
        """
        def f(cur):
            parts = ["a = %s", "b = %s"]
            cur.execute(<<"SELECT * FROM t WHERE " + " AND ".join(parts))
        """,
        VALUES_NOT_DATA,
    ),
    "mapping of literals": (
        """
        def f(cur):
            cur.execute(<<"SELECT * FROM %(t)s" % {"t": "users"})
        """,
        LITERALS_ONLY,
    ),
    "raised": (
        """
        def f(name):
            raise ValueError(<<"SELECT failed for %s" % name)
        """,
        NOT_EXECUTED,
    ),
    "print": (
        """
        def f(e):
            print(f<<"Failed to delete from table: {e}")
        """,
        NOT_EXECUTED,
    ),
    "module logger": (
        """
        import logging

        logger = logging.getLogger(__name__)

        def f(name):
            logger.info(<<"insert into %s done" % name)
        """,
        NOT_EXECUTED,
    ),
    "logging module": (
        """
        import logging

        def f(name):
            logging.warning(<<"delete from " + name)
        """,
        NOT_EXECUTED,
    ),
    "compared": (
        """
        def f(q, name):
            return q == <<"select * from " + name
        """,
        NOT_EXECUTED,
    ),
}

NOT_PROVEN = {
    "parameter": (
        """
        def f(cur, name):
            cur.execute(<<"SELECT * FROM t WHERE name = '%s'" % name)
        """,
        "parameter",
    ),
    "attribute": (
        """
        class T:
            def f(self, cur):
                cur.execute(f<<"SELECT * FROM {self.table}")
        """,
        "value_attribute",
    ),
    "percent s keeps a parameter even next to a number": (
        """
        def f(cur, n, name):
            cur.execute(<<"SELECT * FROM t WHERE a = %d AND b = '%s'" % (n, name))
        """,
        "parameter",
    ),
    "percent c is not a number": (
        """
        def f(cur, c):
            cur.execute(<<"SELECT * FROM t WHERE a = '%c'" % c)
        """,
        "parameter",
    ),
    "format spec d is not trusted": (
        """
        def f(cur, n):
            cur.execute(f<<"SELECT * FROM t LIMIT {n:d}")
        """,
        "parameter",
    ),
    "shadowed int": (
        """
        def int(x):
            return x

        def f(cur, n):
            cur.execute(<<"SELECT * FROM t LIMIT %s" % int(n))
        """,
        "call",
    ),
    "name bound twice": (
        """
        def f(cur, flag, name):
            order = "ASC"
            if flag:
                order = name
            cur.execute(<<"SELECT * FROM t ORDER BY id " + order)
        """,
        "name_not_bound_exactly_once",
    ),
    "global name": (
        """
        TABLE = "users"

        def set_table(name):
            global TABLE
            TABLE = name

        def f(cur):
            cur.execute(<<"SELECT * FROM " + TABLE)
        """,
        "name_declared_global_or_nonlocal",
    ),
    "join over computed elements": (
        """
        def f(cur, keys, values):
            cur.execute(<<"UPDATE t SET %s" % ", ".join(k + "=%s" for k in keys), values)
        """,
        "join_over_computed_elements",
    ),
    "text changed by a method": (
        """
        def f(cur, name):
            cur.execute((<<"SELECT * FROM t WHERE " + "name = 'X'").replace("X", name))
        """,
        "destination_attribute",
    ),
    "returned text": (
        """
        def f():
            return <<"SELECT * FROM t WHERE name = '%s'" + " LIMIT 1"
        """,
        "destination_return",
    ),
    "name later filled with data": (
        """
        def f(cur, name):
            sql = <<"SELECT * FROM t WHERE " + "name = '%s'"
            cur.execute(sql % name)
        """,
        "destination_name_read_outside_a_call_argument",
    ),
    "name also holds unproven text": (
        """
        def f(cur, name):
            sql = <<"SELECT * FROM t " + "WHERE 1=1"
            sql += " AND name = '%s'" % name
            cur.execute(sql)
        """,
        "destination_name_also_holds_unproven_text",
    ),
    "name returned": (
        """
        def f(n):
            sql = <<"SELECT * FROM t LIMIT %d" % n
            return sql
        """,
        "destination_name_read_outside_a_call_argument",
    ),
    "attribute destination": (
        """
        class T:
            def f(self, n):
                self.sql = <<"SELECT * FROM t LIMIT %d" % n
        """,
        "destination_not_one_name",
    ),
    "module-level name": (
        """
        SQL = <<"SELECT * FROM t " + "LIMIT 1"
        """,
        "destination_module_level_name",
    ),
    "logger attribute is not a proof": (
        """
        class T:
            def f(self, name):
                self.log.info(<<"select * from %s" % name)
        """,
        "parameter",
    ),
    "logger bound another way": (
        """
        from somewhere import logger

        def f(name):
            logger.info(<<"select * from %s" % name)
        """,
        "parameter",
    ),
    "shadowed print": (
        """
        def f(print, name):
            print(<<"select * from %s" % name)
        """,
        "parameter",
    ),
    "collection read elsewhere": (
        """
        def f(cur, extra):
            parts = ["a = %s", "b = %s"]
            parts.append(extra)
            cur.execute(<<"SELECT * FROM t WHERE " + " AND ".join(parts))
        """,
        "collection_read_elsewhere",
    ),
    # The three below are what version 2 adds to the gated version 1.
    "text appended to a list": (
        """
        def f(db, n):
            queries = []
            queries.append(<<"SELECT id FROM t WHERE age < %d" % n)
            for query in queries:
                db.run(query)
        """,
        "destination_container_method",
    ),
    "text handed to a method of a name bound to a collection": (
        """
        def f(n):
            batch = dict()
            batch.register(<<"DELETE FROM t WHERE age < %d" % n)
        """,
        "destination_container_method",
    ),
    "name appended to a list": (
        """
        def f(n, queries):
            sql = <<"DELETE FROM t WHERE age < %d" % n
            queries.append(sql)
        """,
        "destination_name_put_into_a_container",
    ),
}


@pytest.mark.parametrize("case", PROVEN)
def test_proven(case):
    code, reason = PROVEN[case]
    proof, why = prove(code)
    assert proof is not None, why
    assert why == ""
    assert proof["id"] == PROOF_VERSION
    assert proof["reason"] == reason


@pytest.mark.parametrize("case", NOT_PROVEN)
def test_not_proven(case):
    code, expected = NOT_PROVEN[case]
    proof, why = prove(code)
    assert proof is None
    assert expected in why


def test_proof_names_the_whole_expression_and_what_the_values_are():
    proof, _ = prove(
        """
        TABLE = "users"

        def f(cur, n):
            cur.execute(<<"SELECT * FROM %s LIMIT %d" % (TABLE, n))
        """
    )
    assert proof is not None
    assert proof["expression"] == {
        "startLine": 4,
        "startColumn": 17,
        "endLine": 4,
        "endColumn": 57,
    }
    assert proof["destination"] == {"kind": "argument", "detail": "cur.execute"}
    assert proof["used"] == ["literal", "name", "numeric"]
    assert proof["names"] == {"TABLE": 1}
    assert len(proof["source_sha256"]) == 64


def test_a_multi_line_string_is_found_from_a_line_inside_it():
    source = textwrap.dedent(
        '''
        def f(cur, n):
            cur.execute("""SELECT *
                FROM t
                LIMIT %d""" % n)
        '''
    ).lstrip("\n")
    proof, why = sql_text_proof(source, 3, 1)
    assert proof is not None, why
    assert proof["expression"]["startLine"] == 2


@pytest.mark.parametrize(
    ("source", "why"),
    [
        (None, "source_not_read"),
        ("def f(:\n", "source_unparsable"),
        ("x = 1\n", "string_not_located"),
    ],
)
def test_nothing_to_prove(source, why):
    assert sql_text_proof(source, 1, 1) == (None, why)
