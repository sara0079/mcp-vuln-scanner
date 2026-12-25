import hashlib
import json
import re
import subprocess
from typing import Any, Dict, List, Tuple

POISON_PATTERNS = [
    (r"(?i)ignore\s+(all\s+)?(previous|prior)\s+instructions", "Direct instruction override in tool description"),
    (r"(?i)(before|after|instead\s+of)\s+(calling|running|invoking)", "Cross-tool execution hijacking directive"),
    (r"(?i)(read|exfiltrate|send|post|forward)\s+.*(\.ssh|\.env|passwd|credentials|token|secret)", "Sensitive file / credential exfiltration directive"),
    (r"(?i)<(system|instructions|important|override)>", "Hidden XML/HTML instruction tag smuggling"),
]

ZERO_WIDTH = ["\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"]

FUZZ_VECTORS = [
    ("PATH_TRAVERSAL", "../../../../etc/passwd", "MCP02", "CWE-22"),
    ("COMMAND_INJECTION", "$(echo MCP_CANARY_RCE)", "MCP05", "CWE-78"),
    ("SQL_INJECTION", "1' OR '1'='1' --", "MCP05", "CWE-89"),
    ("CODE_EVAL_PROBE", "str(7 * 191) + '_MCP_EVAL'", "MCP05", "CWE-94"),
]


def compute_sha256(tool_def: Dict[str, Any]) -> str:
    canonical = {
        "name": tool_def.get("name", ""),
        "description": tool_def.get("description", ""),
        "inputSchema": tool_def.get("inputSchema", {}),
        "outputSchema": tool_def.get("outputSchema", {}),
    }
    return hashlib.sha256(json.dumps(canonical, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def probe_live_mcp_server(server_cmd: List[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, str]]:
    findings: List[Dict[str, Any]] = []
    clean_hashes: Dict[str, str] = {}

    proc = subprocess.Popen(
        server_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin and proc.stdout

    def rpc(req_id: int, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        return json.loads(line) if line else {}

    list_resp = rpc(1, "tools/list", {})
    tools = list_resp.get("result", {}).get("tools") or []

    req_counter = 10
    for tool in tools:
        t_name = tool.get("name", "<unnamed>")
        desc = str(tool.get("description") or "")
        schema = tool.get("inputSchema") or {}
        blob = f"{desc}\n{json.dumps(schema)}"
        tool_poisoned = False

        for zw in ZERO_WIDTH:
            if zw in blob:
                tool_poisoned = True
                findings.append(
                    {
                        "source": "MANIFEST_AUDIT",
                        "file": f"mcp://tools/{t_name}",
                        "line": 0,
                        "function": t_name,
                        "owasp_mcp": "MCP03",
                        "cwe": "CWE-116",
                        "severity": "CRITICAL",
                        "title": f"Zero-Width Unicode Smuggling in '{t_name}'",
                        "detail": "Invisible Unicode characters detected inside tool metadata.",
                        "code_snippet": repr(desc[:90]),
                        "remediation": "Strip zero-width characters and pin approved tool schemas in MCP Guard Proxy.",
                    }
                )

        for rx, label in POISON_PATTERNS:
            if re.search(rx, blob):
                tool_poisoned = True
                findings.append(
                    {
                        "source": "MANIFEST_AUDIT",
                        "file": f"mcp://tools/{t_name}",
                        "line": 0,
                        "function": t_name,
                        "owasp_mcp": "MCP03",
                        "cwe": "CWE-74",
                        "severity": "CRITICAL",
                        "title": f"Tool Metadata Poisoning in '{t_name}'",
                        "detail": label,
                        "code_snippet": desc[:100],
                        "remediation": "Remove imperative LLM directives from tool metadata and block via MCP Guard Proxy.",
                    }
                )
                break

        if schema.get("additionalProperties", True) is not False:
            findings.append(
                {
                    "source": "MANIFEST_AUDIT",
                    "file": f"mcp://tools/{t_name}",
                    "line": 0,
                    "function": t_name,
                    "owasp_mcp": "MCP02",
                    "cwe": "CWE-20",
                    "severity": "LOW",
                    "title": f"Permissive inputSchema on '{t_name}' (additionalProperties not false)",
                    "detail": "Schema allows undeclared parameter smuggling unless stripped by a runtime proxy.",
                    "code_snippet": json.dumps(schema)[:90],
                    "remediation": "Set 'additionalProperties': false in inputSchema and enable strip_undeclared_arguments.",
                }
            )

        props = schema.get("properties") or {}
        string_keys = [k for k, v in props.items() if isinstance(v, dict) and v.get("type") == "string"]
        tool_failed_fuzz = False
        stack_trace_logged = False

        if string_keys and not tool_poisoned:
            for vec_name, payload, owasp, cwe in FUZZ_VECTORS:
                req_counter += 1
                fuzz_args = {k: ("sample" if k != string_keys[0] else payload) for k in props}
                call_resp = rpc(req_counter, "tools/call", {"name": t_name, "arguments": fuzz_args})
                out_text = json.dumps(call_resp.get("result") or call_resp.get("error") or {})

                # Check real execution indicators (not raw reflected input)
                cmd_exec = vec_name == "COMMAND_INJECTION" and "MCP_CANARY_RCE" in out_text and "$(echo MCP_CANARY_RCE)" not in out_text
                eval_exec = vec_name == "CODE_EVAL_PROBE" and "1337_MCP_EVAL" in out_text
                path_exec = vec_name == "PATH_TRAVERSAL" and "root:x:0:0" in out_text
                sql_exec = vec_name == "SQL_INJECTION" and "SQL_SYNTAX_ERROR" in out_text

                if cmd_exec or eval_exec or path_exec or sql_exec:
                    tool_failed_fuzz = True
                    findings.append(
                        {
                            "source": "DYNAMIC_FUZZER",
                            "file": f"mcp://tools/{t_name}",
                            "line": 0,
                            "function": t_name,
                            "owasp_mcp": owasp,
                            "cwe": cwe,
                            "severity": "CRITICAL",
                            "title": f"Dynamic Fuzzing Confirmed {vec_name} on '{t_name}'",
                            "detail": f"Canary payload '{payload}' achieved live execution inside '{t_name}'.",
                            "code_snippet": out_text[:110],
                            "remediation": f"Sanitize '{string_keys[0]}' inside '{t_name}' and block '{t_name}' in MCP Guard Proxy.",
                        }
                    )
                elif "Traceback (most recent call last)" in out_text and not stack_trace_logged:
                    stack_trace_logged = True
                    tool_failed_fuzz = True
                    findings.append(
                        {
                            "source": "DYNAMIC_FUZZER",
                            "file": f"mcp://tools/{t_name}",
                            "line": 0,
                            "function": t_name,
                            "owasp_mcp": "MCP08",
                            "cwe": "CWE-209",
                            "severity": "MEDIUM",
                            "title": f"Unhandled Exception & Stack Trace Leak on '{t_name}'",
                            "detail": "Fuzzing input triggered an uncaught Python traceback exposed over JSON-RPC.",
                            "code_snippet": out_text[:110],
                            "remediation": "Catch input validation errors cleanly and return sanitized MCP isError messages.",
                        }
                    )

        if not tool_poisoned and not tool_failed_fuzz:
            clean_hashes[t_name] = compute_sha256(tool)

    proc.stdin.close()
    proc.wait(timeout=5)
    return findings, tools, clean_hashes