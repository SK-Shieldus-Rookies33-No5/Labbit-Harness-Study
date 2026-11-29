"""DBMS 오류 문구 지문 판정: sqlmap kb_errors 계열 표 기준으로 종류를 결정한다."""

import pytest

from base_harness.tools.builtin.sqli.dbms import fingerprint_dbms


@pytest.mark.parametrize(
    "text, dbms",
    [
        ("ORA-01756: quoted string not properly terminated", "oracle"),
        ("ORA-00933: SQL command not properly ended", "oracle"),
        ("ORA-00904: \"X\": invalid identifier", "oracle"),
        ("ora-12726 unclosed quote detected", "oracle"),
        (
            "You have an error in your SQL syntax; check the manual that corresponds "
            "to your MySQL server version",
            "mysql",
        ),
        ("com.mysql.jdbc.exceptions.MySQLSyntaxErrorException", "mysql"),
        ('syntax error at or near "\'":', "postgresql"),
        ("Unclosed quotation mark after the character string 'abc'.", "mssql"),
        ('sqlite3.OperationalError: near "\'": syntax error', "sqlite3"),
        ('unrecognized token: "\'"', "sqlite3"),
    ],
)
def test_characteristic_error_text_names_one_dbms(text, dbms):
    assert fingerprint_dbms(text) == (dbms, fingerprint_dbms(text)[1])
    assert fingerprint_dbms(text)[0] == dbms


@pytest.mark.parametrize(
    "text",
    [
        "",
        "SQL failure",
        "Internal Server Error",
        "검색 쿼리를 실행하지 못했습니다.",
        "backend database rejected the query",
    ],
)
def test_uncharacteristic_text_is_not_a_dbms_signal(text):
    assert fingerprint_dbms(text) is None


def test_conflicting_signatures_are_not_decided():
    mixed = "ORA-01756 reported while PostgreSQL said: syntax error at or near"
    assert fingerprint_dbms(mixed) is None
    mixed2 = 'near "\'": syntax error and you have an error in your SQL syntax'
    assert fingerprint_dbms(mixed2) is None
