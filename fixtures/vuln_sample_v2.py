"""Intentionally vulnerable fixture for CodeGuardian expanded rules (v2).

Exercises CG-SEC-004 through CG-SEC-009. DO NOT deploy or execute.
"""
import hashlib
import os
import pickle
import subprocess

import requests
import yaml
from markupsafe import Markup


def xss_markup(name):
    return Markup(f"<p>Hello, {name}</p>")


def ssrf_fetch(url):
    return requests.get(url)


def cmd_injection(cmd):
    os.system(cmd)
    return subprocess.run(cmd, shell=True)


def weak_hash(data):
    return hashlib.md5(data).hexdigest()


def insecure_deser(payload):
    return pickle.loads(payload)


def yaml_load_unsafe(data):
    return yaml.load(data)


def tls_disabled(url):
    return requests.get(url, verify=False)
