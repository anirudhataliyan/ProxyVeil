import hashlib
import json
from pathlib import Path

import pytest

from app.discovery.openapi import parse_openapi

FIXTURES = Path(__file__).parent / "fixtures" / "apisguru"


@pytest.mark.parametrize(
    ("filename", "expected_operations"),
    [
        ("authentiq.json", 14),
        ("qakka.json", 10),
        ("nasa-apod.json", 1),
    ],
)
def test_apisguru_openapi_fixtures_parse(filename, expected_operations):
    document = (FIXTURES / filename).read_bytes()
    spec = json.loads(document)

    endpoints = parse_openapi(document)

    assert spec["openapi"].startswith("3.")
    assert spec["info"]["license"]["name"] == "Apache 2.0"
    assert len(endpoints) == expected_operations
    assert all(endpoint["method"] for endpoint in endpoints)
    assert all(endpoint["path"].startswith("/") for endpoint in endpoints)


def test_apisguru_fixtures_cover_parameters_and_security():
    authentiq = parse_openapi((FIXTURES / "authentiq.json").read_bytes())
    nasa = parse_openapi((FIXTURES / "nasa-apod.json").read_bytes())

    assert any(endpoint["query_parameters"] for endpoint in authentiq)
    assert any(endpoint["body_required"] for endpoint in authentiq)
    assert nasa[0]["auth_required"] is True
    assert {parameter["name"] for parameter in nasa[0]["query_parameters"]} == {"date", "hd"}


def test_apisguru_fixture_checksums_match_attribution():
    expected = {
        "authentiq.json": "c80f55a97519b0b77838e17d309a1dea17c9659a3316c17b9b084c4ed7037a82",
        "qakka.json": "a44e69094051de548be0fed37e9dba7cae73eec32d8f1561e20e06102946bbe1",
        "nasa-apod.json": "e082b43d8945db2345b088be41be4982f67fd116e129e7e194f156a4b4143028",
    }

    for filename, checksum in expected.items():
        actual = hashlib.sha256((FIXTURES / filename).read_bytes()).hexdigest()
        assert actual == checksum
