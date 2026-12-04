"""Recognize specialist check names across report and worker boundaries."""

import re
import unicodedata


def is_bola_check(check: str) -> bool:
    normalized = unicodedata.normalize("NFKC", check).casefold()
    words = re.findall(r"[^\W_]+", normalized)
    if {"bola", "idor"}.intersection(words):
        return True
    return "".join(words) in {
        "bola",
        "idor",
        "bolaidor",
        "idorbola",
        "brokenobjectlevelauthorization",
        "insecuredirectobjectreference",
        "insecuredirectobjectreferences",
    }


def is_xss_check(check: str) -> bool:
    normalized = unicodedata.normalize("NFKC", check).casefold()
    words = re.findall(r"[^\W_]+", normalized)
    return "xss" in words or "xss" in "".join(words) or "crosssitescripting" in "".join(words)


def is_file_download_check(check: str) -> bool:
    normalized = unicodedata.normalize("NFKC", check).casefold()
    words = re.findall(r"[^\W_]+", normalized)
    joined = "".join(words)
    return joined in {
        "filedownload",
        "filedownloadpathtraversal",
        "pathtraversal",
        "directorytraversal",
    }


def specialist_check(check: str) -> bool:
    normalized = unicodedata.normalize("NFKC", check).casefold()
    words = re.findall(r"[^\W_]+", normalized)
    joined = "".join(words)
    return (
        is_bola_check(check)
        or is_xss_check(check)
        or is_file_download_check(check)
        or "sqli" in words
        or "sqlinjection" in joined
        or "lfi" in words
        or any(
            term in joined
            for term in (
                "pathtraversal",
                "filedownload",
                "directorytraversal",
                "localfileinclusion",
            )
        )
    )
