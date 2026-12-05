import os
import ast
import subprocess
import requests
from urllib.parse import quote
from db import cur


def run(v):
    data = open('/srv/files/' + v).read()
    return True
