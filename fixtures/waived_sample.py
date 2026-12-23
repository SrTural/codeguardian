"""Fixture for waiver reporting (cg-ignore / noqa). DO NOT deploy or execute."""
import requests


def fetch_a(url):
    return requests.get(url)  # cg-ignore: CG-SEC-005


def fetch_b(url):
    return requests.get(url)  # cg-ignore: CG-SEC-005


def run_expr(expr):
    return eval(expr)  # cg-ignore: CG-SEC-002
