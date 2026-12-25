import argparse
import sys
import uuid
from rich.console import Console
from rich.table import Table
from scanner.ast_analyzer import scan_python_target
from scanner.bridge_exporter import export_ecosystem_artifacts
from scanner.dynamic_prober import probe_live_mcp_server

console = Console()


def main() -> None:
    parser = argparse.ArgumentParser(description="MCP Vuln Scanner — Static AST + Dynamic JSON-RPC Security Discovery")
    parser.add_argument("--source", required=True, help="Path to Python MCP server file or directory")
    parser.add_argument("--cmd", nargs="+", required=True, help="Command to launch live MCP stdio server for dynamic probing")
    args = parser.parse_args()

    scan_id = f"SCAN-{uuid.uuid4().hex[:8].upper()}"
    console.print(f"[bold cyan]Running MCP Vulnerability Scan ({scan_id})...[/bold cyan]")

    ast_findings = scan_python_target(args.source)
    dyn_findings, tools, clean_hashes = probe_live_mcp_server(args.cmd)
    all_findings = ast_findings + dyn_findings

    paths = export_ecosystem_artifacts(scan_id, args.source, all_findings, clean_hashes)

    table = Table(title=f"MCP Vulnerability Discovery Report — {scan_id}")
    table.add_column("Source", style="dim")
    table.add_column("OWASP / CWE", style="cyan")
    table.add_column("Severity")
    table.add_column("Finding")
    table.add_column("Location")

    for f in all_findings:
        sev = f["severity"]
        color = "bold red" if sev == "CRITICAL" else ("red" if sev == "HIGH" else "yellow")
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        table.add_row(f["source"], f"{f['owasp_mcp']} ({f['cwe']})", f"[{color}]{sev}[/{color}]", f["title"], loc)

    console.print(table)
    console.print(f"\n[bold green]Clean Verified Tools Pinned:[/bold green] {list(clean_hashes.keys())}")
    console.print("[bold cyan]Ecosystem Bridge Artifacts Generated:[/bold cyan]")
    for k, v in paths.items():
        console.print(f"  • {k}: {v}")


if __name__ == "__main__":
    main()