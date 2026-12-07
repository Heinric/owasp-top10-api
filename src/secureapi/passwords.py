"""Password policy (A07 Authentication Failures), following NIST SP 800-63B:
length over composition rules, and a check against common and breached passwords.
The list here is a small sample; in production it would be a breached-password
service (for example the k-anonymity range API from Have I Been Pwned)."""

from __future__ import annotations

COMMON = {
    "123456789012",
    "password1234",
    "qwertyuiop12",
    "senha1234567",
    "iloveyou1234",
    "admin1234567",
    "welcome12345",
    "letmein12345",
    "passw0rd1234",
    "abc123456789",
    "000000000000",
    "111111111111",
    "correcthorsebatterystaple",
    "trocar@123456",
    "mudar@123456",
}


def problems(password: str, email: str) -> list[str]:
    issues = []
    if len(password) < 12:
        issues.append("use at least 12 characters")
    if len(password) > 128:
        issues.append("use at most 128 characters")
    if password.lower() in COMMON:
        issues.append("this password is too common")
    local = email.split("@", 1)[0].lower()
    if len(local) >= 4 and local in password.lower():
        issues.append("do not use your email in the password")
    if len(set(password)) < 5:
        issues.append("use more different characters")
    return issues
