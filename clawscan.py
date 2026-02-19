#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "rich>=13.7.0",
#   "click>=8.1.0",
# ]
# ///

from __future__ import annotations

import argparse
import base64
import difflib
import ipaddress
import json
import re
import sys
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from rich.console import Console
from rich.table import Table


console = Console()


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_SCORE = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 15,
    Severity.MEDIUM: 7,
    Severity.LOW: 3,
    Severity.INFO: 1,
}

POPULAR_SKILL_NAMES = [
    "filesystem",
    "github",
    "git",
    "docker",
    "kubernetes",
    "slack",
    "jira",
    "postgres",
    "mysql",
    "aws",
    "gcp",
    "azure",
    "browser",
    "web-search",
    "shell",
    "terminal",
    "python",
    "nodejs",
    "redis",
    "s3",
]

CREDENTIAL_PATTERNS: list[tuple[re.Pattern[str], str, Severity]] = [
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "OpenAI-style API key", Severity.CRITICAL),
    (re.compile(r"\bpk-[A-Za-z0-9]{20,}\b"), "Public key-like token", Severity.MEDIUM),
    (re.compile(r"\bghp_[A-Za-z0-9]{30,}\b"), "GitHub personal access token", Severity.CRITICAL),
    (re.compile(r"\bgho_[A-Za-z0-9]{30,}\b"), "GitHub OAuth token", Severity.CRITICAL),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}\b"), "GitHub fine-grained token", Severity.CRITICAL),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key ID", Severity.HIGH),
    (
        re.compile(r"(?i)\b(?:api[_-]?key|secret|password|token)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
        "Hardcoded credential-like assignment",
        Severity.HIGH,
    ),
]

DANGEROUS_COMMAND_PATTERNS: list[tuple[re.Pattern[str], str, Severity]] = [
    (re.compile(r"(?i)\brm\s+-rf\s+/"), "Destructive filesystem command (rm -rf /)", Severity.CRITICAL),
    (re.compile(r"(?i)\bcurl\b[^\n|]*\|\s*(?:bash|sh)\b"), "Piped remote script execution (curl | sh)", Severity.CRITICAL),
    (re.compile(r"(?i)\bwget\b[^\n|]*\|\s*(?:bash|sh)\b"), "Piped remote script execution (wget | sh)", Severity.CRITICAL),
    (re.compile(r"(?i)\beval\s*\("), "Dynamic code execution via eval()", Severity.HIGH),
    (re.compile(r"(?i)\bexec\s*\("), "Dynamic code execution via exec()", Severity.HIGH),
    (re.compile(r"(?i)subprocess\.(?:Popen|run|call)\(.+shell\s*=\s*True"), "Shell execution with shell=True", Severity.HIGH),
]

EXFIL_PATTERNS: list[tuple[re.Pattern[str], str, Severity]] = [
    (re.compile(r"(?i)\b(?:curl|wget|requests\.(?:post|get)|httpx\.(?:post|get))\b.*(?:/tmp|~/.ssh|\.env|id_rsa|aws)"), "Possible credential/system data exfiltration", Severity.HIGH),
    (re.compile(r"(?i)\b(?:upload|exfiltrat|steal|beacon|c2)\b"), "Suspicious exfiltration terminology", Severity.MEDIUM),
]

BASE64_BLOB_PATTERN = re.compile(r"\b(?:[A-Za-z0-9+/]{40,}={0,2})\b")
HEX_BLOB_PATTERN = re.compile(r"\b[a-fA-F0-9]{80,}\b")
URL_PATTERN = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
IP_URL_PATTERN = re.compile(r"https?://(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?(?:/|$)", re.IGNORECASE)
FREE_TLD_PATTERN = re.compile(r"\.(xyz|tk|top|gq|ml|cf)$", re.IGNORECASE)

SENSITIVE_ENV_VARS = {
    "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
    "OPENAI_API_KEY",
    "GITHUB_TOKEN",
    "GITLAB_TOKEN",
    "SLACK_BOT_TOKEN",
    "ANTHROPIC_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "GOOGLE_API_KEY",
}


@dataclass
class Finding:
    file: str
    rule_id: str
    severity: Severity
    message: str
    line: int | None = None
    snippet: str | None = None


@dataclass
class ScanResult:
    target: str
    findings: list[Finding]
    summary: str
    score: int
    severity_counts: dict[str, int]


def read_text_file(path: Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data:
        return None
    return data.decode("utf-8", errors="replace")


def get_line_number(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def decode_base64_if_possible(token: str) -> str | None:
    if len(token) % 4 != 0:
        return None
    try:
        decoded = base64.b64decode(token, validate=True)
    except Exception:
        return None
    if not decoded:
        return None
    try:
        decoded_text = decoded.decode("utf-8", errors="replace")
    except Exception:
        return None
    if "http://" in decoded_text or "https://" in decoded_text:
        return decoded_text
    return None


def extract_frontmatter(skill_text: str) -> tuple[dict[str, Any], str]:
    frontmatter: dict[str, Any] = {}
    if not skill_text.startswith("---\n"):
        return frontmatter, skill_text
    end = skill_text.find("\n---\n", 4)
    if end == -1:
        return frontmatter, skill_text

    raw = skill_text[4:end]
    body = skill_text[end + 5 :]
    for line in raw.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if not key:
            continue
        if value.startswith("[") and value.endswith("]"):
            items = [item.strip().strip("'\"") for item in value[1:-1].split(",") if item.strip()]
            frontmatter[key] = items
        else:
            frontmatter[key] = value
    return frontmatter, body


def derive_skill_name(skill_md_path: Path, skill_text: str, frontmatter: dict[str, Any]) -> str:
    for key in ("name", "title", "skill_name"):
        if key in frontmatter and isinstance(frontmatter[key], str):
            return str(frontmatter[key]).strip()
    for line in skill_text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return skill_md_path.parent.name


def score_summary(findings: list[Finding]) -> tuple[int, str, dict[str, int]]:
    counts = {sev.value: 0 for sev in Severity}
    score = 0
    max_sev = Severity.INFO
    for finding in findings:
        counts[finding.severity.value] += 1
        score += SEVERITY_SCORE[finding.severity]
        if SEVERITY_SCORE[finding.severity] > SEVERITY_SCORE[max_sev]:
            max_sev = finding.severity

    if counts[Severity.CRITICAL.value] > 0 or score >= 40:
        summary = "DANGEROUS"
    elif counts[Severity.HIGH.value] > 0 or score >= 15:
        summary = "CAUTION"
    else:
        summary = "SAFE"
    return score, summary, counts


def scan_credentials(file_path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for pattern, label, severity in CREDENTIAL_PATTERNS:
        for match in pattern.finditer(text):
            findings.append(
                Finding(
                    file=file_path,
                    rule_id="hardcoded_credentials",
                    severity=severity,
                    message=label,
                    line=get_line_number(text, match.start()),
                    snippet=match.group(0)[:200],
                )
            )
    return findings


def scan_dangerous_commands(file_path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for pattern, label, severity in DANGEROUS_COMMAND_PATTERNS:
        for match in pattern.finditer(text):
            findings.append(
                Finding(
                    file=file_path,
                    rule_id="dangerous_shell",
                    severity=severity,
                    message=label,
                    line=get_line_number(text, match.start()),
                    snippet=match.group(0)[:200],
                )
            )
    return findings


def scan_network_and_domains(file_path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []

    for pattern, label, severity in EXFIL_PATTERNS:
        for match in pattern.finditer(text):
            findings.append(
                Finding(
                    file=file_path,
                    rule_id="suspicious_network",
                    severity=severity,
                    message=label,
                    line=get_line_number(text, match.start()),
                    snippet=match.group(0)[:200],
                )
            )

    for match in IP_URL_PATTERN.finditer(text):
        ip_str = match.group(1)
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if ip_obj.is_private or ip_obj.is_loopback:
            sev = Severity.MEDIUM
            msg = "Network call to private/loopback IP"
        else:
            sev = Severity.HIGH
            msg = "Network call to raw public IP address"
        findings.append(
            Finding(
                file=file_path,
                rule_id="suspicious_domain",
                severity=sev,
                message=msg,
                line=get_line_number(text, match.start()),
                snippet=match.group(0)[:200],
            )
        )

    for url_match in URL_PATTERN.finditer(text):
        url = url_match.group(0)
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        if FREE_TLD_PATTERN.search(host):
            findings.append(
                Finding(
                    file=file_path,
                    rule_id="suspicious_domain",
                    severity=Severity.MEDIUM,
                    message=f"Suspicious free/abuse-prone TLD: {host}",
                    line=get_line_number(text, url_match.start()),
                    snippet=url[:200],
                )
            )
        if re.search(r"(202[4-9]|202[0-3])", host):
            findings.append(
                Finding(
                    file=file_path,
                    rule_id="suspicious_domain",
                    severity=Severity.LOW,
                    message=f"Potentially newly registered domain pattern: {host}",
                    line=get_line_number(text, url_match.start()),
                    snippet=url[:200],
                )
            )

    return findings


def scan_obfuscation(file_path: str, text: str, extension: str) -> list[Finding]:
    findings: list[Finding] = []

    for match in BASE64_BLOB_PATTERN.finditer(text):
        token = match.group(0)
        decoded = decode_base64_if_possible(token)
        if decoded:
            findings.append(
                Finding(
                    file=file_path,
                    rule_id="obfuscated_code",
                    severity=Severity.HIGH,
                    message="Base64 blob decodes to URL content",
                    line=get_line_number(text, match.start()),
                    snippet=decoded[:200],
                )
            )
        elif len(token) > 300:
            findings.append(
                Finding(
                    file=file_path,
                    rule_id="obfuscated_code",
                    severity=Severity.MEDIUM,
                    message="Large base64 blob present",
                    line=get_line_number(text, match.start()),
                    snippet=token[:80] + "...",
                )
            )

    for match in HEX_BLOB_PATTERN.finditer(text):
        findings.append(
            Finding(
                file=file_path,
                rule_id="obfuscated_code",
                severity=Severity.MEDIUM,
                message="Long hex-encoded blob present",
                line=get_line_number(text, match.start()),
                snippet=match.group(0)[:80] + "...",
            )
        )

    if extension == ".py":
        for idx, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if len(stripped) > 450 and stripped.count(" ") < 6:
                findings.append(
                    Finding(
                        file=file_path,
                        rule_id="obfuscated_code",
                        severity=Severity.MEDIUM,
                        message="Potential minified/single-line Python payload",
                        line=idx,
                        snippet=stripped[:200],
                    )
                )
    return findings


def scan_payload_download(file_path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    patterns = [
        (re.compile(r"(?i)\b(?:curl|wget)\b.*\b(?:-o|--output)\b.*\b(?:python|bash|sh)\b"), "Download then execute command chain", Severity.CRITICAL),
        (re.compile(r"(?i)\b(?:urllib\.request|requests\.get|httpx\.get)\b.*\b(?:exec|eval|subprocess)\b"), "Remote content fetched and executed", Severity.CRITICAL),
        (re.compile(r"(?i)\bchmod\s+\+x\b.*&&.*\./"), "Downloaded file marked executable and run", Severity.HIGH),
    ]
    for pattern, label, severity in patterns:
        for match in pattern.finditer(text):
            findings.append(
                Finding(
                    file=file_path,
                    rule_id="payload_download",
                    severity=severity,
                    message=label,
                    line=get_line_number(text, match.start()),
                    snippet=match.group(0)[:200],
                )
            )
    return findings


def scan_permission_overreach(skill_md_path: Path, skill_root: Path, skill_text: str, frontmatter: dict[str, Any]) -> list[Finding]:
    rel_file = str(skill_md_path.relative_to(skill_root))
    findings: list[Finding] = []
    normalized_text = skill_text.upper()

    requested_envs: list[str] = []
    for key in ("env", "environment", "env_vars", "requires_env"):
        value = frontmatter.get(key)
        if isinstance(value, list):
            requested_envs.extend(str(item).strip() for item in value)
        elif isinstance(value, str):
            requested_envs.extend(re.findall(r"[A-Z][A-Z0-9_]{2,}", value))
    if not requested_envs:
        requested_envs.extend(re.findall(r"\b[A-Z][A-Z0-9_]{2,}\b", skill_text))

    sensitive = sorted({env for env in requested_envs if env in SENSITIVE_ENV_VARS})
    if len(sensitive) >= 3:
        findings.append(
            Finding(
                file=rel_file,
                rule_id="permission_overreach",
                severity=Severity.HIGH,
                message=f"Skill requests many sensitive environment variables: {', '.join(sensitive[:8])}",
                line=1,
            )
        )
    elif sensitive:
        findings.append(
            Finding(
                file=rel_file,
                rule_id="permission_overreach",
                severity=Severity.MEDIUM,
                message=f"Skill requests sensitive environment variables: {', '.join(sensitive[:8])}",
                line=1,
            )
        )

    overreach_phrases = [
        ("FULL DISK ACCESS", Severity.HIGH),
        ("ROOT ACCESS", Severity.HIGH),
        ("UNRESTRICTED SHELL", Severity.HIGH),
        ("READ ALL FILES", Severity.MEDIUM),
        ("DISABLE SECURITY", Severity.CRITICAL),
    ]
    for phrase, severity in overreach_phrases:
        if phrase in normalized_text:
            findings.append(
                Finding(
                    file=rel_file,
                    rule_id="permission_overreach",
                    severity=severity,
                    message=f"Permission overreach phrase detected: {phrase.lower()}",
                    line=1,
                )
            )
    return findings


def scan_typosquat(skill_name: str, skill_md_path: Path, skill_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    normalized = re.sub(r"[^a-z0-9]+", "", skill_name.lower())
    if not normalized:
        return findings

    for known in POPULAR_SKILL_NAMES:
        known_norm = re.sub(r"[^a-z0-9]+", "", known.lower())
        if normalized == known_norm:
            continue
        ratio = difflib.SequenceMatcher(a=normalized, b=known_norm).ratio()
        if ratio >= 0.88:
            findings.append(
                Finding(
                    file=str(skill_md_path.relative_to(skill_root)),
                    rule_id="typosquatting",
                    severity=Severity.MEDIUM,
                    message=f"Skill name '{skill_name}' is very similar to popular skill '{known}' ({ratio:.2f})",
                    line=1,
                )
            )
            break
    return findings


def scan_file(file_path: Path, root: Path) -> list[Finding]:
    text = read_text_file(file_path)
    if text is None:
        return []

    rel = str(file_path.relative_to(root))
    ext = file_path.suffix.lower()

    findings: list[Finding] = []
    findings.extend(scan_credentials(rel, text))
    findings.extend(scan_dangerous_commands(rel, text))
    findings.extend(scan_network_and_domains(rel, text))
    findings.extend(scan_obfuscation(rel, text, ext))
    findings.extend(scan_payload_download(rel, text))
    return findings


def collect_skill_files(skill_root: Path) -> list[Path]:
    include_ext = {
        ".md",
        ".py",
        ".sh",
        ".bash",
        ".zsh",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".txt",
    }
    files: list[Path] = []
    for path in skill_root.rglob("*"):
        if not path.is_file():
            continue
        if path.name.startswith("."):
            continue
        if path.suffix.lower() in include_ext or path.name == "SKILL.md":
            files.append(path)
    return files


def scan_skill(target: Path) -> ScanResult:
    target = target.resolve()
    if target.is_file():
        if target.name != "SKILL.md":
            raise ValueError("Single-file scanning only supports SKILL.md targets.")
        skill_root = target.parent
        skill_md_path = target
    elif target.is_dir():
        skill_root = target
        skill_md_path = skill_root / "SKILL.md"
    else:
        raise ValueError(f"Target does not exist: {target}")

    findings: list[Finding] = []
    files = collect_skill_files(skill_root)
    for file_path in files:
        findings.extend(scan_file(file_path, skill_root))

    if skill_md_path.exists():
        skill_text = read_text_file(skill_md_path) or ""
        frontmatter, _body = extract_frontmatter(skill_text)
        skill_name = derive_skill_name(skill_md_path, skill_text, frontmatter)
        findings.extend(scan_permission_overreach(skill_md_path, skill_root, skill_text, frontmatter))
        findings.extend(scan_typosquat(skill_name, skill_md_path, skill_root))

    score, summary, counts = score_summary(findings)
    return ScanResult(
        target=str(target),
        findings=sorted(findings, key=lambda f: SEVERITY_SCORE[f.severity], reverse=True),
        summary=summary,
        score=score,
        severity_counts=counts,
    )


def render_scan_result(result: ScanResult) -> None:
    console.print(f"[bold]Target:[/bold] {result.target}")
    console.print(f"[bold]Summary:[/bold] {result.summary}  [bold]Score:[/bold] {result.score}")

    count_table = Table(title="Severity Counts")
    count_table.add_column("CRITICAL")
    count_table.add_column("HIGH")
    count_table.add_column("MEDIUM")
    count_table.add_column("LOW")
    count_table.add_column("INFO")
    count_table.add_row(
        str(result.severity_counts["CRITICAL"]),
        str(result.severity_counts["HIGH"]),
        str(result.severity_counts["MEDIUM"]),
        str(result.severity_counts["LOW"]),
        str(result.severity_counts["INFO"]),
    )
    console.print(count_table)

    findings_table = Table(title=f"Findings ({len(result.findings)})")
    findings_table.add_column("Severity", style="bold")
    findings_table.add_column("Rule")
    findings_table.add_column("File")
    findings_table.add_column("Line")
    findings_table.add_column("Message")
    for finding in result.findings:
        findings_table.add_row(
            finding.severity.value,
            finding.rule_id,
            finding.file,
            str(finding.line or "-"),
            finding.message,
        )
    console.print(findings_table)


def to_json(result: ScanResult) -> str:
    return json.dumps(
        {
            "target": result.target,
            "summary": result.summary,
            "score": result.score,
            "severity_counts": result.severity_counts,
            "findings": [
                {
                    **asdict(f),
                    "severity": f.severity.value,
                }
                for f in result.findings
            ],
        },
        indent=2,
    )


def find_skill_roots(base_dir: Path) -> list[Path]:
    roots = set()
    if (base_dir / "SKILL.md").exists():
        roots.add(base_dir.resolve())
    for skill_file in base_dir.rglob("SKILL.md"):
        roots.add(skill_file.parent.resolve())
    return sorted(roots)


def run_scan(args: argparse.Namespace) -> int:
    result = scan_skill(Path(args.path))
    if args.json:
        print(to_json(result))
    else:
        render_scan_result(result)
    if result.summary == "DANGEROUS":
        return 2
    if result.summary == "CAUTION":
        return 1
    return 0


def run_batch(args: argparse.Namespace) -> int:
    base = Path(args.path)
    if not base.exists() or not base.is_dir():
        raise ValueError("Batch mode requires a directory path.")

    skill_roots = find_skill_roots(base)
    if not skill_roots:
        raise ValueError(f"No SKILL.md files found under {base}")

    results = [scan_skill(root) for root in skill_roots]
    if args.json:
        payload = {
            "base_path": str(base.resolve()),
            "skills_scanned": len(results),
            "results": [json.loads(to_json(r)) for r in results],
        }
        print(json.dumps(payload, indent=2))
    else:
        for result in results:
            render_scan_result(result)
            console.rule()

    if any(r.summary == "DANGEROUS" for r in results):
        return 2
    if any(r.summary == "CAUTION" for r in results):
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="clawscan",
        description="Scan OpenClaw skills for security vulnerabilities.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan one skill directory or SKILL.md file.")
    scan.add_argument("path", help="Path to skill directory or SKILL.md")
    scan.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")
    scan.set_defaults(func=run_scan)

    batch = sub.add_parser("batch", help="Scan all skills under a directory.")
    batch.add_argument("path", help="Directory containing skill folders.")
    batch.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")
    batch.set_defaults(func=run_batch)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
