import functools
import subprocess

launch = functools.partial(subprocess.run, shell=True)


def start():
    launch("ls -l")  # EXPECT: clean check=cwe.injection.command
