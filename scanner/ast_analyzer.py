import ast
import re
from pathlib import Path
from typing import Any, Dict, List

SECRET_REGEXES = [
    (re.compile(r"sk-[a-zA-Z0-9]{16,}"), "Hardcoded OpenAI-style API key"),
    (re.compile(r"AIza[0-9A-Za-z\-_]{20,}"), "Hardcoded Google API key"),
    (re.compile(r"(?i)(password|secret|api_key|token)\s*=\s*['\"][^'\"]{8,}['\"]"), "Hardcoded credential assignment"),
]

DANGEROUS_CALLS = {
    "os.system": ("MCP05", "CWE-78", "CRITICAL", "OS Command Injection via os.system()", "Use subprocess.run([...], shell=False) with strict allowlisted arguments."),
    "os.popen": ("MCP05", "CWE-78", "CRITICAL", "OS Command Injection via os.popen()", "Replace with subprocess.run([...], shell=False)."),
    "eval": ("MCP05", "CWE-94", "CRITICAL", "Arbitrary Code Execution via eval()", "Replace eval() with ast.literal_eval() or strict JSON parsing."),
    "exec": ("MCP05", "CWE-94", "CRITICAL", "Arbitrary Code Execution via exec()", "Remove dynamic exec() execution from MCP tool handlers."),
    "pickle.loads": ("MCP04", "CWE-502", "HIGH", "Unsafe Deserialization via pickle.loads()", "Use json.loads() with Pydantic schema validation instead of pickle."),
}


class MCPASTVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str, source_lines: List[str]) -> None:
        self.file_path = file_path
        self.source_lines = source_lines
        self.findings: List[Dict[str, Any]] = []
        self.current_func: str = "<module>"

    def _add(self, lineno: int, owasp: str, cwe: str, severity: str, title: str, detail: str, remediation: str) -> None:
        snippet = self.source_lines[lineno - 1].strip() if 0 < lineno <= len(self.source_lines) else ""
        self.findings.append(
            {
                "source": "AST_STATIC",
                "file": self.file_path,
                "line": lineno,
                "function": self.current_func,
                "owasp_mcp": owasp,
                "cwe": cwe,
                "severity": severity,
                "title": title,
                "detail": detail,
                "code_snippet": snippet,
                "remediation": remediation,
            }
        )

    def _resolve_call_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            prefix = self._resolve_call_name(node.value)
            return f"{prefix}.{node.attr}" if prefix else node.attr
        return ""

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        prev = self.current_func
        self.current_func = node.name
        func_src = "\n".join(self.source_lines[node.lineno - 1 : getattr(node, "end_lineno", node.lineno)])

        # Check file-access sinks without path traversal guardrails
        if re.search(r"\b(open|read_text|write_text|Path)\s*\(", func_src) and not re.search(
            r"(is_relative_to|commonpath|abspath|realpath)", func_src
        ):
            self._add(
                node.lineno,
                "MCP02",
                "CWE-22",
                "HIGH",
                f"Potential Path Traversal in '{node.name}()'",
                "File I/O detected without canonical base-directory boundary verification (.resolve().is_relative_to()).",
                "Resolve target path with Path(base_dir, user_path).resolve() and assert target.is_relative_to(base_dir).",
            )

        self.generic_visit(node)
        self.current_func = prev

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._resolve_call_name(node.func)

        if call_name in DANGEROUS_CALLS:
            owasp, cwe, sev, title, rem = DANGEROUS_CALLS[call_name]
            self._add(node.lineno, owasp, cwe, sev, title, f"Dangerous execution sink '{call_name}' invoked in '{self.current_func}'.", rem)

        if call_name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(
                        node.lineno,
                        "MCP05",
                        "CWE-78",
                        "CRITICAL",
                        f"Command Injection Sink ({call_name} with shell=True)",
                        "Invoking subprocess with shell=True allows shell metacharacter injection via MCP tool parameters.",
                        "Pass command arguments as a list with shell=False.",
                    )

        if call_name in ("requests.get", "requests.post", "httpx.get", "httpx.post"):
            self._add(
                node.lineno,
                "MCP06",
                "CWE-918",
                "MEDIUM",
                f"Potential SSRF Sink via {call_name}()",
                "Outbound HTTP request inside MCP server handler; verify destination host allowlisting.",
                "Validate URL scheme (https) and enforce an explicit domain/IP allowlist before fetching.",
            )

        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str):
            for rx, label in SECRET_REGEXES:
                if rx.search(node.value):
                    self._add(
                        node.lineno,
                        "MCP01",
                        "CWE-798",
                        "CRITICAL",
                        label,
                        f"Static secret literal detected in '{self.current_func}'.",
                        "Move secrets to environment variables or an enterprise secrets vault; never hardcode in MCP server code.",
                    )
        self.generic_visit(node)


def scan_python_target(target_path: str) -> List[Dict[str, Any]]:
    path = Path(target_path)
    py_files = [path] if path.is_file() else list(path.rglob("*.py"))
    all_findings: List[Dict[str, Any]] = []

    for f in py_files:
        if ".venv" in f.parts or "__pycache__" in f.parts:
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        for idx, line in enumerate(lines, start=1):
            for rx, label in SECRET_REGEXES:
                if rx.search(line) and "SECRET_REGEXES" not in line:
                    all_findings.append(
                        {
                            "source": "AST_STATIC",
                            "file": str(f),
                            "line": idx,
                            "function": "<source>",
                            "owasp_mcp": "MCP01",
                            "cwe": "CWE-798",
                            "severity": "CRITICAL",
                            "title": label,
                            "detail": "Credential pattern matched in source file.",
                            "code_snippet": line.strip()[:80],
                            "remediation": "Load credentials dynamically from a secret manager at runtime.",
                        }
                    )
        tree = ast.parse(text, filename=str(f))
        visitor = MCPASTVisitor(str(f), lines)
        visitor.visit(tree)
        all_findings.extend(visitor.findings)

    # Deduplicate by (file, line, title)
    seen = set()
    unique = []
    for item in all_findings:
        key = (item["file"], item["line"], item["title"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique