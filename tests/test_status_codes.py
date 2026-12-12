import sys
from pathlib import Path

import pytest

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))
import monitor_extensions as ext


def test_default_rule():
    assert ext.parse_expected_status_codes("") == "200-399"
    assert ext.status_code_is_expected(200, "") is True
    assert ext.status_code_is_expected(399, "") is True
    assert ext.status_code_is_expected(404, "") is False


def test_single_and_range_codes():
    rule = ext.parse_expected_status_codes("200, 201，301-302")
    assert rule == "200,201,301-302"
    assert ext.status_code_is_expected(201, rule) is True
    assert ext.status_code_is_expected(302, rule) is True
    assert ext.status_code_is_expected(404, rule) is False


def test_wildcard_and_custom_404():
    assert ext.parse_expected_status_codes("2xx,404") == "200-299,404"
    assert ext.status_code_is_expected(204, "2xx,404") is True
    assert ext.status_code_is_expected(404, "2xx,404") is True
    assert ext.status_code_is_expected(500, "2xx,404") is False


@pytest.mark.parametrize("bad", ["99", "600", "abc", "399-200", "20x"])
def test_invalid_rules_rejected(bad):
    with pytest.raises(ValueError):
        ext.parse_expected_status_codes(bad)
