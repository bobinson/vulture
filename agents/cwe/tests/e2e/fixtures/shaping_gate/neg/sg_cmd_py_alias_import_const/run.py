from subprocess import run as launch


def start():
    launch("ls -l", shell=True)  # EXPECT: clean check=cwe.injection.command
