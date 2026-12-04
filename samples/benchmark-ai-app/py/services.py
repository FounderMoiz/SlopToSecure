import os
import subprocess

REPORTS = "/srv/reports"


def read_report(name):
    path = os.path.join(REPORTS, name)
    with open(path) as fh:
        return fh.read()


def archive(folder):
    return subprocess.run("tar czf backup.tgz " + folder, shell=True, check=True)


def safe_archive():
    return subprocess.run("tar czf nightly.tgz /srv/data", shell=True, check=True)
