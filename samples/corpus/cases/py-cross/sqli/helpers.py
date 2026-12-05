import os
import ast
import subprocess
import requests
from urllib.parse import quote
from db import cur


def run(v):
    cur.execute("SELECT * FROM t WHERE c = '" + v + "'")
    return True
