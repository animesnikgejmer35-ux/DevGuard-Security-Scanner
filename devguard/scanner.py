"""Heuristic, dependency-free static checks for Python source files."""

from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".tox", "node_modules", "dist", "build",
}

SECRET_NAME = re.compile(r"(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)", re.I)
SECRET_VALUE = re.compile(r"(?i)(?:api[_-]?key|token|secret|password)\s*[:=]\s*['\"][^'\"]{8,}['\"]")
RULES = {
    "DG001": ("high", "Possible hard-coded credential", "Move secrets to environment variables or a secret manager."),
    "DG002": ("high", "Dynamic code execution", "Avoid eval/exec; use a safe parser or explicit dispatch."),
    "DG003": ("high", "Shell-enabled subprocess", "Pass an argument list and keep shell=False."),
    "DG004": ("high", "Unsafe pickle deserialization", "Never unpickle untrusted data; use a safe serialization format."),
    "DG005": ("medium", "Weak cryptographic hash", "Use SHA-256 or a modern password-hashing algorithm as appropriate."),
    "DG006": ("medium", "TLS verification disabled", "Keep certificate verification enabled and configure a trusted CA bundle."),
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    path: str
    line: int
    remediation: str

    def to_dict(self) -> dict:
        return asdict(self)


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _is_true(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


class _Visitor(ast.NodeVisitor):
    def __init__(self, path: str, source: str) -> None:
        self.path = path
        self.lines = source.splitlines()
        self.findings: list[Finding] = []

    def add(self, rule_id: str, line: int) -> None:
        severity, message, remediation = RULES[rule_id]
        self.findings.append(Finding(rule_id, severity, message, self.path, line, remediation))

    def visit_Assign(self, node: ast.Assign) -> None:
        names = [target.id for target in node.targets if isinstance(target, ast.Name)]
        if any(SECRET_NAME.search(name) for name in names) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            if len(node.value.value) >= 6 and node.value.value.lower() not in {"changeme", "your_key", "example", "placeholder"}:
                self.add("DG001", node.lineno)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.target, ast.Name) and SECRET_NAME.search(node.target.id):
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) and len(node.value.value) >= 6:
                self.add("DG001", node.lineno)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node.func)
        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            self.add("DG002", node.lineno)
        if name.startswith("subprocess.") and any(keyword.arg == "shell" and _is_true(keyword.value) for keyword in node.keywords):
            self.add("DG003", node.lineno)
        if name == "pickle.loads" or name.endswith(".pickle.loads"):
            self.add("DG004", node.lineno)
        if name in {"hashlib.md5", "hashlib.sha1"}:
            self.add("DG005", node.lineno)
        if name in {"requests.get", "requests.post", "requests.put", "requests.delete", "requests.request"}:
            if any(keyword.arg == "verify" and isinstance(keyword.value, ast.Constant) and keyword.value.value is False for keyword in node.keywords):
                self.add("DG006", node.lineno)
        self.generic_visit(node)


def scan_source(source: str, path: str = "<memory>") -> list[Finding]:
    """Scan one Python source string and return sorted findings."""
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError:
        return []
    visitor = _Visitor(path, source)
    visitor.visit(tree)
    # A source line can trigger only one instance of a rule.
    unique = {(f.rule_id, f.path, f.line): f for f in visitor.findings}
    return sorted(unique.values(), key=lambda f: (f.path, f.line, f.rule_id))


def iter_python_files(root: Path) -> Iterable[Path]:
    for path in sorted(root.rglob("*.py")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file():
            yield path


def scan_path(root: str | Path) -> list[Finding]:
    """Scan a Python file or directory recursively."""
    target = Path(root)
    if target.is_file():
        paths = [target] if target.suffix == ".py" else []
        base = target.parent
    elif target.is_dir():
        paths = list(iter_python_files(target))
        base = target
    else:
        raise FileNotFoundError(f"Path does not exist: {target}")

    findings: list[Finding] = []
    for path in paths:
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        findings.extend(scan_source(source, path.relative_to(base).as_posix()))
    return sorted(findings, key=lambda f: (f.path, f.line, f.rule_id))
