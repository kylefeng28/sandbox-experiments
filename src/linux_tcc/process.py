import subprocess


def run(*args, data=None, stderr=None):
    return subprocess.run(args, input=data, stderr=stderr, stdout=subprocess.PIPE, check=True).stdout
