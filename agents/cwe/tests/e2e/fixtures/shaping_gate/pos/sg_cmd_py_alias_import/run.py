from subprocess import run as launch

from flask import request


def start():
    launch(request.args["c"], shell=True)  # EXPECT: finding check=cwe.injection.command
