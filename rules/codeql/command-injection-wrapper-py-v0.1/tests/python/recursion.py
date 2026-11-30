"""Same-slot self-calls are excluded; changed slots and mutual recursion stay reported."""

import os


def recursive(cmd, depth):
    if depth:
        return recursive(cmd, depth - 1)  # no-alert
    return os.system(cmd)


def literal_recursion(cmd, depth):
    if depth:
        return literal_recursion("echo fixed", depth - 1)  # no-alert
    return os.system(cmd)


outside = input()
recursive(outside, 2)  # expect: wrapper; function=recursive; sinks=system
recursive("echo fixed", 2)  # no-alert
literal_recursion(outside, 2)  # expect: wrapper; function=literal_recursion; sinks=system


def recursive_star(*args):
    if args[1]:
        return recursive_star(*args)  # no-alert
    return os.system(args[0])


def shifted_star(*args):
    if len(args) > 1:
        return shifted_star(args[1])  # expect: wrapper; function=shifted_star; sinks=system
    return os.system(args[0])


recursive_star(outside, 2)  # expect: wrapper; function=recursive_star; sinks=system
recursive_star("echo fixed", 2)  # no-alert
shifted_star("echo fixed", outside)  # no-alert


def mutual_left(cmd, depth):
    if depth:
        return mutual_right(cmd, depth - 1)  # expect: wrapper; function=mutual_right; sinks=system
    return os.system(cmd)


def mutual_right(cmd, depth):
    if depth:
        return mutual_left(cmd, depth - 1)  # expect: wrapper; function=mutual_left; sinks=system
    return os.system(cmd)


def shifted_spread(*args):
    os.system(args[1])
    shifted_spread("echo fixed", *args)  # expect: wrapper; function=shifted_spread; sinks=system


shifted_spread(outside, "echo fixed")  # no-alert


def same_spread(prefix, *args):
    os.system(args[1])
    same_spread(prefix, *args)  # no-alert


same_spread("prefix", "echo fixed", outside)  # expect: wrapper; function=same_spread; sinks=system
same_spread("prefix", outside, "echo fixed")  # no-alert
