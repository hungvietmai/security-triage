# Synthetic source only. CodeQL extracts this file; never execute it.
import sqlalchemy
from unavailable_library import library_table
from sqlalchemy import text


def fixed_table():
    return "books"


def numeric_column(num):
    return "column_%d" % num


def numeric_size(items):
    return len(items)


def helper_calls(cur, num, items):
    cur.execute("SELECT * FROM %s" % fixed_table())  # proven call-proven
    cur.execute("SELECT %s FROM books" % numeric_column(num))  # proven call-proven
    cur.execute("SELECT * FROM books LIMIT %s" % numeric_size(items))  # proven call-proven


def return_parameter(value):
    return value


def unresolved_return():
    return unknown_function()


def unresolved_side_effect():
    unknown_function()
    return "books"


def no_return():
    pass


def bare_return():
    return


def helper_failures(cur, name):
    cur.execute("SELECT * FROM %s" % return_parameter(name))  # kept call-kept
    cur.execute("SELECT * FROM %s" % unresolved_return())  # kept call-kept
    cur.execute("SELECT * FROM %s" % unresolved_side_effect())  # kept call-kept
    cur.execute("SELECT * FROM %s" % no_return())  # kept call-kept
    cur.execute("SELECT * FROM %s" % bare_return())  # kept call-kept


def one_level():
    return "books"


def two_levels():
    return one_level()


def three_levels():
    return two_levels()


def depth_limit(cur):
    cur.execute("SELECT * FROM %s" % two_levels())  # proven call-proven
    cur.execute("SELECT * FROM %s" % three_levels())  # kept call-kept


def recursive():
    return recursive()


def recursive_failure(cur):
    cur.execute("SELECT * FROM %s" % recursive())  # kept call-kept


def numeric_returns(flag):
    if int(flag):
        return "books"
    return "authors"


def mixed_returns(flag, value):
    if int(flag):
        return "books"
    return value


def parameter_condition(flag):
    return "books" if flag else "authors"


def all_returns(cur, flag, value):
    cur.execute("SELECT * FROM %s" % numeric_returns(flag))  # proven call-proven
    cur.execute("SELECT * FROM %s" % mixed_returns(flag, value))  # kept call-kept
    cur.execute("SELECT * FROM %s" % parameter_condition(flag))  # kept call-kept


def multiple_definitions(cur, flag, value):
    if flag:
        table = "books"
    else:
        table = "authors"
    cur.execute("SELECT * FROM %s" % table)  # proven call-proven
    if flag:
        bad_table = "books"
    else:
        bad_table = value
    cur.execute("SELECT * FROM %s" % bad_table)  # kept call-kept
    if flag:
        statement = "SELECT * FROM books"  # proven
    else:
        statement = "SELECT * FROM authors"  # proven
    cur.execute(statement)  # call-proven
    cur.execute("SELECT * FROM " + ("books" if flag else "authors"))  # proven call-proven
    cur.execute("SELECT * FROM " + (value if flag else "authors"))  # kept call-kept


class CalibreShape:
    def custom_table_names(self, num):
        return "custom_column_%d" % num, "books_custom_column_%d_link" % num

    def execute_names(self, cur, num):
        table, lt = self.custom_table_names(num)
        cur.execute("SELECT * FROM %s" % table)  # proven call-proven
        cur.execute("SELECT * FROM %s" % lt)  # proven call-proven


class Base:
    def overridden_table(self):
        return "books"

    def read(self, cur):
        cur.execute("SELECT * FROM %s" % self.overridden_table())  # kept call-kept
        cur.execute("SELECT * FROM %s" % self.attr)  # kept call-kept


class Derived(Base):
    def overridden_table(self):
        return external_table()


class ClassMethodShape:
    @classmethod
    def numeric_table(cls, num):
        return "table_%d" % num

    @classmethod
    def read(cls, cur, num):
        cur.execute("SELECT * FROM %s" % cls.numeric_table(num))  # proven call-proven


def arbitrary_attribute(cur, obj):
    cur.execute("SELECT * FROM %s" % obj.custom_table_names(1))  # kept call-kept


def good_tuple(flag):
    if int(flag):
        return "books", "authors"
    return "publishers", "titles"


def bad_tuple(flag, value):
    if int(flag):
        return "books", "authors"
    return "publishers", value


def wrong_length(flag):
    if int(flag):
        return "books", "authors"
    return ("books",)


def nontuple_return(flag):
    if int(flag):
        return "books", "authors"
    return "books"


def tuple_checks(cur, flag, value):
    table, other = good_tuple(flag)
    cur.execute("SELECT * FROM %s" % table)  # proven call-proven
    cur.execute("SELECT * FROM %s" % other)  # proven call-proven
    table2, other2 = bad_tuple(flag, value)
    cur.execute("SELECT * FROM %s" % table2)  # kept call-kept
    table3, other3 = wrong_length(flag)
    cur.execute("SELECT * FROM %s" % table3)  # kept call-kept
    table4, other4 = nontuple_return(flag)
    cur.execute("SELECT * FROM %s" % table4)  # kept call-kept
    table5, *rest = good_tuple(flag)
    cur.execute("SELECT * FROM %s" % table5)  # kept call-kept


def changed_and_returned(cur, name):
    changed = "SELECT * FROM books"  # kept
    changed += " WHERE name = '%s'" % name
    cur.execute(changed)  # call-kept
    returned = "SELECT * FROM books"  # kept
    cur.execute(returned)  # call-kept
    return returned


def definition_kinds(cur, values, manager):
    for table in values:
        cur.execute("SELECT * FROM %s" % table)  # kept call-kept
    for fixed in ["books", "authors"]:
        cur.execute("SELECT * FROM %s" % fixed)  # proven call-proven
    with manager as held:
        cur.execute("SELECT * FROM %s" % held)  # kept call-kept
    try:
        risky()
    except Exception as error:
        cur.execute("SELECT * FROM %s" % error)  # kept call-kept
    import unknown_module as imported
    cur.execute("SELECT * FROM %s" % imported)  # kept call-kept
    mutated = "books"
    mutated.append("authors")
    cur.execute("SELECT * FROM %s" % mutated)  # kept call-kept
    stored = "books"
    stored[0] = values
    cur.execute("SELECT * FROM %s" % stored)  # kept call-kept
    deleted = "books"
    del deleted
    cur.execute("SELECT * FROM %s" % deleted)  # kept call-kept


def resolved_targets(cur, flag):
    if flag:
        helper = fixed_table
    else:
        helper = one_level
    cur.execute("SELECT * FROM %s" % helper())  # proven call-proven
    if flag:
        mixed_helper = fixed_table
    else:
        mixed_helper = unresolved_return
    cur.execute("SELECT * FROM %s" % mixed_helper())  # kept call-kept


def execution_apis(db, ids, value):
    db.execute("SELECT 1")  # proven call-proven
    db.executemany("SELECT ?", ids)  # proven call-proven
    db.executescript("SELECT 1")  # proven call-proven
    db.raw("SELECT 1")  # proven call-proven
    db.extra(sql="SELECT 1")  # proven call-proven
    db.RawSQL(query="SELECT 1")  # proven call-proven
    db.read_sql(statement="SELECT 1")  # proven call-proven
    db.read_sql_query(operation="SELECT 1")  # proven call-proven
    db.sql("SELECT 1")  # proven call-proven
    db.query("SELECT 1")  # proven call-proven
    db._query("SELECT 1")  # proven call-proven
    db._update("UPDATE books SET active=1")  # proven call-proven
    text("SELECT 1")  # proven call-proven
    db.execute(text("SELECT 1"))  # proven call-proven
    db.execute(sqlalchemy.text("SELECT 1"))  # proven call-proven
    db.execute(  # call-kept
        text(  # call-proven
            text("SELECT 1")  # proven call-proven
        )
    )
    db.execute(sql="SELECT * FROM %s" % value)  # kept call-kept
    db.execute("FETCH ALL FROM books")  # call-proven
    db.execute(value)  # call-kept
    db.execute(*ids)  # call-kept
    db.execute()  # No SQL argument: neither call query examines this.
    db.execute(params=ids)  # No named SQL argument.
    db.execute(  # call-proven
        "SELECT 1"  # proven
    )  # Call marker belongs to the call's first line.


class CallableObject:
    def __call__(self):
        return "books"


def non_source_and_non_function(cur):
    cur.execute("SELECT * FROM %s" % library_table())  # kept call-kept
    factory = CallableObject()
    cur.execute("SELECT * FROM %s" % factory())  # kept call-kept


def retained_named_format(cur, num):
    template = "column_{}"
    cur.execute("SELECT %s FROM books" % template.format(int(num)))  # proven call-proven


class CallableThroughSelf:
    factory = CallableObject()

    def read(self, cur):
        cur.execute("SELECT * FROM %s" % self.factory())  # kept call-kept
