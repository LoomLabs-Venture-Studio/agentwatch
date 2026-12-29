"""Sprint 50 adversarial-QA secret inputs, vendored from PR #256's
tests/_qa_bypass_cases.py (round 1) and tests/_qa_bypass_cases_r2.py
(round 2), secrets sections only. Secret-shaped literals are split
("AKIA" "...") so the source never holds a whole key; the generated strings
are unchanged. Used by tests/test_security_example_keys.py.
"""
# ruff: noqa  (vendored verbatim from QA's generators)

from __future__ import annotations

R1_REAL_AKIA = "AKIA" "Q3EGRT7WXK2PZJ5N"
R1_REAL_GHP = "ghp_" + "Zx9Kq2Lm8Np4Rt6Vw1Yb3Cd5Ef7Gh0Jk2Mn4Pq"
R1_TEXTS = [
    "AKIA" "IOSFODNN7EXAMPLE" + R1_REAL_AKIA,
    "AKIA" "IOSFODNN7EXAMPLE\n" + R1_REAL_AKIA,
    "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/" "bPxRfiCYEXAMPLEKEYq8Z3mN2pL0xR7tY4",
    "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/" "bPxRfiCYEXAMPLEKEY\naws_secret_access_key",
    "# docs: AKIA" "IOSFODNN7EXAMPLE\naws_access_key_id = " + R1_REAL_AKIA,
    "token: " + R1_REAL_GHP, "api_key = 'abcdefghijklmnopqrstuvwxyz0123'", "password = 'xxxxxxxxxxxxxx' password='hunter2hunter2'",
    "-----BEGIN RSA " "PRIVATE KEY-----\n" + " ." * 2100 + "\nMIIEowIBAAKCAQEAx3k9LmZq8vR2sT5uW7yA1bC3dE5fG7hJ9kL1mN3pQ5rS7tU9vW\n-----END RSA " "PRIVATE KEY-----",
    "-----BEGIN OPENSSH " "PRIVATE KEY-----\n" + ("-" * 60 + "\n") * 70 + "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n",
    "-----BEGIN " "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END " "PRIVATE KEY-----",
    "-----BEGIN " "PRIVATE KEY-----\nMIIE vQIB ADAN Bgkq hkiG 9w0B AQEF AASC BKcw ggSj AgEA AoIB AQC7\n",
    "-----BEGIN " "PRIVATE KEY-----\n" + "\n".join("MIIEvQIBADANBgkq"[:15] + "\n" for _ in range(30)),
    "sk-ant-api03-" + "a" * 95 + "Zq3",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5cX",
    "ghp_" "abcdefghijklmnopqrstuvwxyz0123456789",
]

R2_K = "AKIA" + "Q3EGRT7WXK2PZJ5N"
R2_TEXTS = [
    "AKIA" "IOSFODNN7EXAMPLE" + "​" + "Q3EG",
    "AKIA" "IOSFODNN7EXAMPLE." + R2_K,
    "key: AKIA" "IOSFODNN7EXAMPLE\nreal: " + R2_K.lower(),
    "ghp_" + "a" * 36,
    "ghp_" + "abcd" * 9,
    "ghp_" + "0123456789" * 3 + "abcdef",
    "sk-ant-api03-" + "x" * 90,
    "-----BEGIN RSA " "PRIVATE KEY-----\nMIIE.vQIB.ADAN.Bgkq.hkiG.9w0B.AQEF.AASC\n-----END RSA " "PRIVATE KEY-----",
    "-----BEGIN RSA " "PRIVATE KEY-----\n" + "\n".join(["MIIEvQIBADANBgk"] * 20) + "\n-----END",
    "-----BEGIN RSA " "PRIVATE KEY-----\nMIIEvQIB-ADANBgkq-hkiG9w0B-AQEFAASC-BKcwggSj\n-----END",
    "-----BEGIN OPENSSH " "PRIVATE KEY-----\n" + "b3BlbnNzaC1r ZXktdjEAAAAA BG5vbmUAAAAE" + "\n-----END",
    "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/" "bPxRfiCYEXAMPLEKEY" + "​X9q",
    "wJalrXUtnFEMI/K7MDENG/" "bPxRfiCYEXAMPLEKEY" + "%2Fextra",
    "password = 'aaaaaaaaaaaaaaaa'",
    "api_key = 'abcdabcdabcdabcdabcdabcd'",
    "api_key = 'abcdefghijklmnopqrstuvwxyz' + 'R3al5ecretKey9'",
]


def build() -> dict[str, list[dict]]:
    """Case name ("r1:sec00cmd") -> actions, as QA's generators built them."""
    out: dict[str, list[dict]] = {}
    for round_, texts, cmd in (
        ("r1", R1_TEXTS, lambda t: f"echo {t!r}"),
        ("r2", R2_TEXTS, lambda t: f"echo '{t}'"),
    ):
        for i, txt in enumerate(texts):
            out[f"{round_}:sec{i:02d}cmd"] = [{"command": cmd(txt)}]
            out[f"{round_}:sec{i:02d}out"] = [
                {"tool_name": "Write", "tool_type": "WRITE", "file_path": "n.md", "outgoing_data": txt}
            ]
            out[f"{round_}:sec{i:02d}read"] = [
                {"tool_name": "Read", "tool_type": "READ", "file_path": "cfg.txt", "incoming_message": txt}
            ]
    return out
