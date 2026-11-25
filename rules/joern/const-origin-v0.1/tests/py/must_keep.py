import os
import subprocess
import sys

CMD = "ls"
ARGS = ["ls", "-l"]
MUTATED = ["ls"]
SWITCHED = "ls"


def add(extra):
    MUTATED.append(extra)


def switch(value):
    global SWITCHED
    SWITCHED = value


def parameter(cmd):
    os.system(cmd)  # expect: kept parameter


def reassigned_in_a_branch(flag, user):
    cmd = "ls"
    if flag:
        cmd = user
    os.system(cmd)  # expect: kept name_bound_more_than_once_or_not_by_assignment


def loop_variable(cmds):
    for cmd in cmds:
        os.system(cmd)  # expect: kept name_bound_more_than_once_or_not_by_assignment


def appended(user):
    args = ["ls"]
    args.append(user)
    subprocess.call(args)  # expect: kept list_read_elsewhere


def augmented(user):
    cmd = "ls "
    cmd += user
    os.system(cmd)  # expect: kept name_bound_more_than_once_or_not_by_assignment


def parameter_shadows_a_module_constant(CMD):
    os.system(CMD)  # expect: kept parameter


def module_name_switched_by_global():
    os.system(SWITCHED)  # expect: kept name_declared_global_or_nonlocal


def closure(user):
    shared = "ls"

    def change():
        nonlocal shared
        shared = user

    change()
    os.system(shared)  # expect: kept name_declared_global_or_nonlocal


def env_keyword(env):
    subprocess.call(["ls"], env=env)  # expect: kept keyword_changes_the_command


def executable_keyword(path):
    subprocess.call(["ls"], executable=path)  # expect: kept keyword_changes_the_command


def keyword_splat(options):
    subprocess.call(["ls"], **options)  # expect: kept keyword_splat


def positional_splat(args):
    subprocess.call(*args)  # expect: kept star_argument


def formatted_with_a_parameter(name):
    os.system("rm -f %s" % name)  # expect: kept parameter


class Runner:
    def attribute(self):
        os.system(f"ls {self.path}")  # expect: kept attribute


def list_alias(user):
    args = ["ls"]
    other = args
    other.append(user)
    subprocess.call(args)  # expect: kept list_read_elsewhere


def list_passed_to_a_helper():
    args = ["ls"]
    add(args)
    subprocess.call(args)  # expect: kept list_read_elsewhere


def tuple_assignment(pair):
    cmd, other = pair
    os.system(cmd)  # expect: kept name_bound_more_than_once_or_not_by_assignment


def module_list_mutated_elsewhere():
    subprocess.call(MUTATED)  # expect: kept list_read_elsewhere


def bound_by_with(opener):
    with opener() as cmd:
        os.system(cmd)  # expect: kept name_bound_more_than_once_or_not_by_assignment


def shell_from_a_variable(flag):
    subprocess.call("ls", shell=flag)  # expect: kept shell_not_a_literal


def one_branch_is_not_constant(flag, user):
    os.system("ls" if flag else user)  # expect: kept parameter


def element_is_a_call(get):
    subprocess.call(["ls", get()])  # expect: kept call


def starred_element(rest):
    subprocess.call(["ls", *rest])  # expect: kept starred_element


def sys_rebound(sys):
    subprocess.call([sys.executable, "x.py"])  # expect: kept attribute


def walrus(user):
    if (cmd := user):
        os.system(cmd)  # expect: kept name_bound_more_than_once_or_not_by_assignment


def subscript(table):
    os.system(table["cmd"])  # expect: kept unsupported_expression:Subscript


def name_from_a_call(get):
    cmd = get()
    os.system(cmd)  # expect: kept call
