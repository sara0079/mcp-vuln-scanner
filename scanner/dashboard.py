import io
import json
import shutil
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List
import openpyxl
from openpyxl.styles import Alignment, Font, PatternFill
from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from scanner.ast_analyzer import scan_python_target
from scanner.bridge_exporter import EXPORT_DIR, export_ecosystem_artifacts
from scanner.dynamic_prober import probe_live_mcp_server

app = FastAPI(title="MCP Vuln Scanner — Static AST & Dynamic JSON-RPC Security Discovery", version="1.0.0")

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
DB_PATH = BASE_DIR / "mcp_scanner.db"
GUARD_PROXY_DIR = BASE_DIR.parent / "mcp-guard-proxy"

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                target_source TEXT NOT NULL,
                critical_count INTEGER NOT NULL,
                high_count INTEGER NOT NULL,
                total_findings INTEGER NOT NULL,
                pinned_tools_json TEXT NOT NULL,
                findings_json TEXT NOT NULL
            )
            """
        )


class ScanRequest(BaseModel):
    source_path: str = "examples/vulnerable_target_server.py"
    server_cmd: List[str] = ["python", "examples/vulnerable_target_server.py"]


@app.get("/")
def serve_ui() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.post("/api/scan")
def run_scan(req: ScanRequest) -> JSONResponse:
    init_db()
    scan_id = f"SCAN-{uuid.uuid4().hex[:8].upper()}"
    ast_findings = scan_python_target(req.source_path)
    dyn_findings, _, clean_hashes = probe_live_mcp_server(req.server_cmd)
    all_findings = ast_findings + dyn_findings

    paths = export_ecosystem_artifacts(scan_id, req.source_path, all_findings, clean_hashes)
    crit = sum(1 for f in all_findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in all_findings if f["severity"] == "HIGH")

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO scans (scan_id, timestamp, target_source, critical_count, high_count, total_findings, pinned_tools_json, findings_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                datetime.now(timezone.utc).isoformat(),
                req.source_path,
                crit,
                high,
                len(all_findings),
                json.dumps(clean_hashes),
                json.dumps(all_findings),
            ),
        )

    return JSONResponse(
        {
            "scan_id": scan_id,
            "summary": {"critical": crit, "high": high, "total": len(all_findings), "clean_pinned": len(clean_hashes)},
            "clean_hashes": clean_hashes,
            "findings": all_findings,
            "artifacts": paths,
        }
    )


@app.get("/api/history")
def get_history() -> JSONResponse:
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 20").fetchall()
        items = []
        for r in rows:
            d = dict(r)
            d["clean_hashes"] = json.loads(d.pop("pinned_tools_json"))
            d["findings"] = json.loads(d.pop("findings_json"))
            items.append(d)
        return JSONResponse({"scans": items})


@app.post("/api/push-to-guard-proxy")
def push_to_guard_proxy() -> JSONResponse:
    src_lock = EXPORT_DIR / "pinned_tools.lock.json"
    src_pol = EXPORT_DIR / "generated_policy.yaml"
    if not src_lock.exists() or not src_pol.exists():
        return JSONResponse({"status": "error", "message": "Run a vulnerability scan first to generate bridge artifacts."}, status_code=400)
    if not GUARD_PROXY_DIR.exists():
        return JSONResponse({"status": "error", "message": f"Sibling directory not found: {GUARD_PROXY_DIR}"}, status_code=404)

    shutil.copy2(src_lock, GUARD_PROXY_DIR / "pinned_tools.lock.json")
    shutil.copy2(src_pol, GUARD_PROXY_DIR / "policy.yaml")
    return JSONResponse(
        {
            "status": "ok",
            "message": f"Synced pinned_tools.lock.json & hardened policy.yaml directly to {GUARD_PROXY_DIR}!",
        }
    )


@app.get("/api/download/{artifact_name}")
def download_artifact(artifact_name: str) -> Response:
    allowed = {
        "eval_studio_cases.json": "application/json",
        "generated_policy.yaml": "application/x-yaml",
        "pinned_tools.lock.json": "application/json",
    }
    if artifact_name not in allowed:
        return Response(status_code=404)
    target = EXPORT_DIR / artifact_name
    if not target.exists():
        return Response(status_code=404)
    return Response(
        content=target.read_bytes(),
        media_type=allowed[artifact_name],
        headers={"Content-Disposition": f'attachment; filename="{artifact_name}"'},
    )


@app.get("/api/export-xlsx/{scan_id}")
def export_scan_xlsx(scan_id: str) -> Response:
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
    if not row:
        return Response(status_code=404)

    findings = json.loads(row["findings_json"])
    clean_hashes = json.loads(row["pinned_tools_json"])

    wb = openpyxl.Workbook()
    header_fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
    crit_fill = PatternFill(start_color="FEE2E2", end_color="FEE2E2", fill_type="solid")
    warn_fill = PatternFill(start_color="FEF3C7", end_color="FEF3C7", fill_type="solid")

    ws1 = wb.active
    ws1.title = "Vulnerability_Summary"
    ws1.append(["MCP Vuln Scanner — Pre-Onboarding Security & GxP Risk Assessment"])
    ws1["A1"].font = Font(size=14, bold=True)
    ws1.append([])
    for k, v in [
        ("Scan ID", row["scan_id"]),
        ("Timestamp (UTC)", row["timestamp"]),
        ("Scanned Target", row["target_source"]),
        ("Critical Findings", row["critical_count"]),
        ("High Findings", row["high_count"]),
        ("Total Findings", row["total_findings"]),
        ("Clean Verified Tools Pinned", ", ".join(clean_hashes.keys()) or "None"),
    ]:
        ws1.append([k, v])
        ws1.cell(ws1.max_row, 1).font = Font(bold=True)
    ws1.column_dimensions["A"].width = 32
    ws1.column_dimensions["B"].width = 64

    ws2 = wb.create_sheet("Findings_&_Remediation")
    ws2.append(["Engine", "OWASP MCP", "CWE", "Severity", "Vulnerability Title", "Location", "Evidence", "Remediation"])
    for c in ws2[1]:
        c.fill = header_fill
        c.font = Font(color="FFFFFF", bold=True)

    for f in findings:
        loc = f"{f['file']}:{f['line']}" if f.get("line") else f["file"]
        ws2.append([f["source"], f["owasp_mcp"], f["cwe"], f["severity"], f["title"], loc, f["code_snippet"], f["remediation"]])
        sev_cell = ws2.cell(ws2.max_row, 4)
        sev_cell.fill = crit_fill if f["severity"] in ("CRITICAL", "HIGH") else warn_fill
        sev_cell.font = Font(bold=True)
        for cell in ws2[ws2.max_row]:
            cell.alignment = Alignment(wrap_text=True, vertical="top")

    for idx, w in enumerate([16, 14, 12, 12, 36, 32, 38, 46], start=1):
        ws2.column_dimensions[openpyxl.utils.get_column_letter(idx)].width = w

    buf = io.BytesIO()
    wb.save(buf)
    return Response(
        content=buf.getvalue(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="MCP_Vuln_Report_{scan_id}.xlsx"'},
    )