import os
import ast
import subprocess
import requests
from urllib.parse import quote
from db import cur


def run(v):
    data = requests.get(v, timeout=5).text
    return True
