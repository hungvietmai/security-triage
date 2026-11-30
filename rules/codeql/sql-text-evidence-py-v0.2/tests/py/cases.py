# Synthetic cases for the SQL text evidence pack; extracted by CodeQL and parsed by the tests, never run.
# A mark is on the first line of the text-building expression: `proven` needs both queries to report the
# expression, `kept` the control query only. A line without a mark must not be reported by either query.
import logging

logger = logging.getLogger(__name__)
TABLE = "users"
SHARED = "users"


def set_shared(name):
    global SHARED
    SHARED = name


def literals(cur, uid):
    cur.execute("SELECT * FROM t " + "WHERE id = %s", (uid,))  # proven call-proven


def percent_d(cur, n):
    cur.execute("SELECT * FROM t LIMIT %d" % n)  # proven call-proven


def int_in_f_string(cur, n):
    cur.execute(f"SELECT * FROM t LIMIT {int(n)}")  # proven call-proven


def len_and_str_of_int(cur, xs, n):
    cur.execute("SELECT %s, %s" % (len(xs), str(int(n))))  # proven call-proven


def placeholder_list(cur, ids):
    cur.execute("SELECT * FROM t WHERE id IN (%s)" % ", ".join(["%s"] * len(ids)), ids)  # proven call-proven


def placeholder_generator(cur, ids):
    cur.execute("SELECT * FROM t WHERE id IN ({})".format(",".join("?" for _ in ids)), ids)  # proven call-proven


def module_constant(cur, uid):
    cur.execute("SELECT * FROM %s WHERE id = ?" % TABLE, (uid,))  # proven call-proven


def local_conditional(cur, desc):
    order = "DESC" if desc else "ASC"
    cur.execute(f"SELECT * FROM t ORDER BY id {order}")  # proven call-proven


def held_by_one_name(cur, n, uid):
    sql = "SELECT * FROM t WHERE a = %d" % n  # proven
    sql += " AND b = %s"
    log(sql)
    cur.execute(sql, (uid,))  # call-kept


def multi_line(cur, n):
    cur.execute(  # call-proven
        "SELECT * FROM t "  # proven
        "WHERE a = %d" % n
    )


def mapping_of_literals(cur):
    cur.execute("SELECT * FROM %(t)s" % {"t": "users"})  # proven call-proven


def parameter(cur, name):
    cur.execute("SELECT * FROM t WHERE name = '%s'" % name)  # kept call-kept


class Table:
    def attribute(self, cur):
        cur.execute(f"SELECT * FROM {self.table}")  # kept call-kept

    def attribute_destination(self, n):
        self.sql = "SELECT * FROM t LIMIT %d" % n  # kept


def percent_s_next_to_a_number(cur, n, name):
    cur.execute("SELECT * FROM t WHERE a = %d AND b = '%s'" % (n, name))  # kept call-kept


def percent_c(cur, c):
    cur.execute("SELECT * FROM t WHERE a = '%c'" % c)  # kept call-kept


def format_spec_d(cur, n):
    cur.execute(f"SELECT * FROM t LIMIT {n:d}")  # kept call-kept


def name_bound_twice(cur, flag, name):
    order = "ASC"
    if flag:
        order = name
    cur.execute("SELECT * FROM t ORDER BY id " + order)  # kept call-kept


def shared_name(cur):
    cur.execute("SELECT * FROM " + SHARED)  # kept call-kept


def join_over_computed_elements(cur, keys, values):
    cur.execute("UPDATE t SET %s" % ", ".join(k + "=%s" for k in keys), values)  # kept call-kept


def changed_by_a_method(cur, name):
    cur.execute(("SELECT * FROM t WHERE " + "name = 'X'").replace("X", name))  # kept call-kept


def returned():
    return "SELECT * FROM t WHERE name = '%s'" + " LIMIT 1"  # kept


def name_later_filled(cur, name):
    sql = "SELECT * FROM t WHERE " + "name = '%s'"  # kept
    cur.execute(sql % name)  # call-kept


def name_also_holds_unproven_text(cur, name):
    sql = "SELECT * FROM t " + "WHERE 1=1"  # kept
    sql += " AND name = '%s'" % name
    cur.execute(sql)  # call-kept


def name_returned(n):
    sql = "SELECT * FROM t LIMIT %d" % n  # kept
    return sql


def appended_to_a_list(db, n):
    queries = []
    queries.append("SELECT id FROM t WHERE age < %d" % n)  # kept
    for query in queries:
        db.run(query)


def name_appended_to_a_list(db, n, queries):
    sql = "DELETE FROM t WHERE age < %d" % n  # kept
    queries.append(sql)


def collection_read_elsewhere(cur, extra):
    parts = ["a = %s", "b = %s"]
    parts.append(extra)
    cur.execute("SELECT * FROM t WHERE " + " AND ".join(parts))  # kept call-kept


def collection_read_once(cur):
    parts = ["a = %s", "b = %s"]
    cur.execute("SELECT * FROM t WHERE " + " AND ".join(parts))  # proven call-proven


def name_defined_by_itself(cur):
    loop = loop + ""
    cur.execute("SELECT * FROM t WHERE " + loop)  # kept call-kept


def unpacked_arguments(cur, args):
    cur.execute("SELECT * FROM {}".format(*args))  # kept call-kept


def raised(name):
    raise ValueError("SELECT failed for %s" % name)  # kept


def logged(name):
    logger.info("insert into %s done" % name)  # kept


def no_sql_word(cur, name):
    cur.execute("FETCH ALL FROM " + name)  # call-kept
