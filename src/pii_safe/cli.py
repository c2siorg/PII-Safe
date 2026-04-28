from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from pii_safe.core.service import PiiSafeService

app = typer.Typer(help="PII-Safe CLI")
console = Console()


@app.command("sanitize")
def sanitize_command(
    input_path: Path = typer.Option(..., help="Input file path (txt/json/jsonl)"),
    output_path: Path = typer.Option(..., help="Output file path"),
    operation: str = typer.Option("analysis", help="Policy context, e.g. analysis/export/storage"),
    incident_id: str = typer.Option("batch-run", help="Incident scope for stable pseudonymization"),
):
    service = PiiSafeService()
    suffix = input_path.suffix.lower()

    if suffix == ".txt":
        content = input_path.read_text(encoding="utf-8")
        result = service.sanitize(content, operation, incident_id)
        output_path.write_text(str(result.sanitized_content), encoding="utf-8")
    elif suffix == ".json":
        payload = json.loads(input_path.read_text(encoding="utf-8"))
        result = service.sanitize(payload, operation, incident_id)
        output_path.write_text(json.dumps(result.sanitized_content, indent=2), encoding="utf-8")
    elif suffix == ".jsonl":
        lines_out: list[str] = []
        for raw in input_path.read_text(encoding="utf-8").splitlines():
            if not raw.strip():
                continue
            payload = json.loads(raw)
            result = service.sanitize(payload, operation, incident_id)
            lines_out.append(json.dumps(result.sanitized_content))
        output_path.write_text("\n".join(lines_out) + "\n", encoding="utf-8")
    else:
        raise typer.BadParameter("Unsupported file type. Use .txt, .json, or .jsonl")

    console.print(f"[green]Sanitized output saved to {output_path}[/green]")


@app.command("audit")
def audit_command(audit_id: str):
    service = PiiSafeService()
    audit = service.get_audit(audit_id)
    if not audit:
        console.print(f"[red]Audit {audit_id} not found[/red]")
        raise typer.Exit(code=1)
    console.print_json(json.dumps(audit))


@app.command("reidentify")
def reidentify_command(incident_id: str, token: str, api_key: Optional[str] = None):
    from pii_safe.config import settings

    if api_key != settings.reid_api_key:
        console.print("[red]Invalid API key[/red]")
        raise typer.Exit(code=1)

    service = PiiSafeService()
    value = service.reidentify(incident_id, token)
    if not value:
        console.print("[red]Token not found[/red]")
        raise typer.Exit(code=1)
    console.print(value)


if __name__ == "__main__":
    app()
