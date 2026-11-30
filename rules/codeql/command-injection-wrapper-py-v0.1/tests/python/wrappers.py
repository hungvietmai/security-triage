"""Cross-file targets, including a misleading same-named safe function."""

import os
import subprocess


def run(cmd):
    return subprocess.call(cmd, shell=True)


def safe_run(cmd):
    return cmd


class Cmd:
    def run(self, cmd):
        return os.system(cmd)

    def invoke(self, cmd):
        return self.run(cmd)  # expect: wrapper; function=run; sinks=system

    @staticmethod
    def onetime_shell(cmd):
        return subprocess.check_output(cmd, shell=True)

    @classmethod
    def class_shell(cls, cmd):
        return os.system(cmd)

    def run_args(self, *args):
        return subprocess.run(*args, shell=True)


class Safe:
    def run(self, cmd):
        return cmd


class Shell:
    def __init__(self, cmd):
        self.status = os.system(cmd)
