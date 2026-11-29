"""sqlmap의 DBMS 오류 사전(kb_errors 계열)을 참고한 응답 오류 문구 판정.

서버가 스스로 보고한 engine 값이 아니라 응답 본문에 나타난 특징적인 DBMS 파서
오류 코드로 백엔드 DBMS 종류를 결정한다. 시그니처가 없거나 둘 이상의 DBMS가
동시에 일치하면 판정하지 않는다.
"""

DBMS_LABELS = {
    "sqlite3": "SQLite",
    "oracle": "Oracle",
    "mysql": "MySQL/MariaDB",
    "postgresql": "PostgreSQL",
    "mssql": "Microsoft SQL Server",
}

# sqlmap의 DBMS별 오류 분류표에서 인용한 특징적 파서 오류 코드·문구(대소문자 무시).
_SIGNATURES: dict[str, tuple[str, ...]] = {
    "oracle": (
        "ORA-01756",  # quoted string not properly terminated
        "ORA-12726",  # unclosed quote detected
        "ORA-00933",  # SQL command not properly ended
        "ORA-00907",  # missing right parenthesis
        "ORA-00936",  # missing required keyword
        "ORA-00904",  # invalid identifier
        "ORA-00917",  # missing comma
        "ORA-00932",  # inconsistent datatypes
    ),
    "sqlite3": (
        '": syntax error',  # near "...": syntax error
        "unrecognized token:",
    ),
    "mysql": (
        "you have an error in your sql syntax",
        "mysqlsyntaxerrorexception",
    ),
    "postgresql": (
        "syntax error at or near",
        "postgresql query failed",
    ),
    "mssql": (
        "unclosed quotation mark",
        "microsoft sql native client",
    ),
}


def fingerprint_dbms(text: str) -> tuple[str, str] | None:
    """응답 오류 문구에서 고유한 DBMS 종류와 근거 시그니처를 돌려준다.

    근거가 없거나 모호하면 ``None``이다. 반환 시그니처는 문구의 실제 일치 부분이
    아니라 고정 표의 시그니처 문자열이며, 판정 근거로 그대로 기록된다.
    """
    if not text:
        return None
    hits: set[str] = set()
    matched: dict[str, str] = {}
    for dbms, signatures in _SIGNATURES.items():
        for signature in signatures:
            if signature.casefold() in text.casefold():
                hits.add(dbms)
                matched[dbms] = signature
                break
    if len(hits) != 1:
        return None
    dbms = hits.pop()
    return dbms, matched[dbms]
