"""The one parser of op command lines shared by op-auth, op-broker and op-connect."""

# op's global flags: these take a value, the rest are switches.
VALUE_FLAGS = {"--account", "--config", "--encoding", "--format", "--session"}
SWITCHES = {"--cache", "--debug", "--iso-timestamps", "--no-color", "--help", "-h", "--version", "-v"}
# Commands that never change an account. `inject` reads stdin; the others take none.
READS = [["read"], ["inject"], ["whoami"], ["item", "get"], ["item", "list"], ["vault", "get"],
         ["vault", "list"], ["document", "get"], ["document", "list"], ["account", "list"],
         ["account", "get"], ["user", "get"], ["user", "list"], ["group", "list"], ["help"]]


def option(args, name):
    """Value of `name` (`--x v` or `--x=v`) before any `--`."""
    for index, arg in enumerate(args):
        if arg == "--":
            break
        if arg.startswith(name + "="):
            return arg.split("=", 1)[1]
        if arg == name and index + 1 < len(args):
            return args[index + 1]
    return None


def command_args(args):
    """The command first, global flags moved after it; [] for an unknown leading flag."""
    index = 0
    while index < len(args) and args[index].startswith("-"):
        key = args[index].split("=", 1)[0]
        if key == "--":
            return args[index + 1:] + args[:index]
        if key in VALUE_FLAGS:
            index += 1 if "=" in args[index] else 2
        elif key in SWITCHES:
            index += 1
        else:
            return []
    return args[index:] + args[:index]


def own_args(args):
    """Arguments before `--`, which belong to op rather than to a launched command."""
    return args[: args.index("--")] if "--" in args else args


def is_read(args):
    """True when the command cannot change anything: a read, help or version."""
    if any(a in ("--help", "-h", "--version", "-v") for a in own_args(args)):
        return True
    command = command_args(args)
    return any(command[: len(r)] == r for r in READS)
