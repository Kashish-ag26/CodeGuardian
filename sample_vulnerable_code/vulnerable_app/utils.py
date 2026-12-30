"""INTENTIONALLY VULNERABLE helpers - FOR LOCAL SCANNER TESTING ONLY."""
import random
import tempfile

import requests
import yaml


def make_reset_token():
    # Insecure random number generation for a security token
    return str(random.randint(100000, 999999))


def write_temp(data):
    # Insecure temporary file creation (race condition)
    path = tempfile.mktemp()
    with open(path, "w") as fh:
        fh.write(data)
    return path


def fetch_internal(url):
    # TLS certificate verification disabled
    return requests.get(url, verify=False, timeout=5).text


def load_config(raw):
    # Unsafe YAML loading
    return yaml.load(raw, Loader=yaml.Loader)


def run_snippet(code):
    exec(code)
