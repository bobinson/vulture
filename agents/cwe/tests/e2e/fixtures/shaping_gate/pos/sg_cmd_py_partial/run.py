import functools
import subprocess

from flask import request

launch = functools.partial(subprocess.run, shell=True)


def start():
    launch(request.args["c"])  # EXPECT: finding check=cwe.injection.command
