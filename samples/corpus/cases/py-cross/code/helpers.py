import os
import ast
import subprocess
import requests
from urllib.parse import quote
from db import cur


def run(v):
    result = eval(v)
    return True
