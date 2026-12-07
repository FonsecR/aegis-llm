"""Typer CLI for AegisLLM: serve proxy, live Rich telemetry dashboard, and policy validation."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Optional

import httpx
import typer
import uvicorn
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from aegis_llm import __version__
from aegis_llm.config import load_policy, load_settings
from aegis_llm.proxy.app import create_app

app = typer.Typer(
    name="aegis-llm",
    help="AegisLLM — Enterprise AI Security Gateway & Runtime Guardrail Proxy.",
    add_completion=False,
)


@app.command("serve")
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host"),
    port: int = typer.Option(8000, "--port", "-p", help="Bind port"),
    upstream: str = typer.Option("http://127.0.0.1:11434", "--upstream", "-u", help="Upstream LLM URL (OpenAI/Ollama/Mock)"),
    policy: Optional[Path] = typer.Option(None, "--policy", help="YAML security policy path"),
) -> None:
    """Inicia o AegisLLM Security Gateway (/v1/chat/completions + /dashboard)."""
    settings = load_settings(upstream_url=upstream, policy_path=policy)
    con = Console(stderr=True)
    con.print(Panel(
        f"[bold cyan]AegisLLM v{__version__}[/bold cyan] listening on [bold white]http://{host}:{port}[/bold white]\n"
        f"Upstream : {settings.upstream_url}\n"
        f"Policy   : {settings.policy_path}\n"
        f"Dashboard: http://{host}:{port}/dashboard",
        border_style="cyan",
        expand=False,
    ))
    fastapi_app = create_app(settings=settings)
    uvicorn.run(fastapi_app, host=host, port=port, log_level="warning")


@app.command("watch")
def watch(
    gateway_url: str = typer.Option("http://127.0.0.1:8000", "--url", "-u", help="URL do AegisLLM Gateway"),
    interval: float = typer.Option(1.0, "--interval", help="Intervalo de atualização em segundos"),
) -> None:
    """Dashboard CLI em tempo real (Rich Live) monitorando bloqueios, DLP e latência."""
    con = Console()
    base = gateway_url.rstrip("/")

    def build_view() -> Table:
        m = httpx.get(f"{base}/admin/metrics", timeout=3.0).json()
        evs = httpx.get(f"{base}/admin/telemetry?limit=15", timeout=3.0).json()
        tbl = Table(
            title=(
                f"AegisLLM Live SecOps | Req: {m['total_requests']} | "
                f"[green]ALLOW: {m['allowed']}[/green] | [yellow]REDACT: {m['redacted']}[/yellow] | "
                f"[red]BLOCK: {m['blocked']}[/red] | Avg Guard: {m['avg_guardrail_latency_ms']}ms"
            ),
            header_style="bold cyan",
        )
        tbl.add_column("Time", no_wrap=True)
        tbl.add_column("Trace", no_wrap=True)
        tbl.add_column("Dir", no_wrap=True)
        tbl.add_column("Decision", no_wrap=True)
        tbl.add_column("Risk", justify="right")
        tbl.add_column("Rules")
        tbl.add_column("Latency", justify="right")
        tbl.add_column("Sanitized Preview")
        styles = {"ALLOW": "bold green", "REDACTED": "bold yellow", "BLOCKED": "bold red", "AUDIT": "bold cyan"}
        for e in evs:
            dec = e["decision"]
            tbl.add_row(
                e["timestamp"][11:19],
                e["trace_id"],
                e["direction"],
                f"[{styles.get(dec, 'white')}]{dec}[/{styles.get(dec, 'white')}]",
                str(e["risk_score"]),
                ", ".join(e.get("triggered_rules") or []) or "—",
                f"{e['latency_ms']}ms",
                (e.get("payload_sanitized") or "")[:60],
            )
        return tbl

    with Live(console=con, refresh_per_second=2) as live:
        while True:
            try:
                live.update(build_view())
            except Exception as exc:
                live.update(Panel(f"[red]Aguardando gateway em {base}... ({exc})[/red]"))
            time.sleep(interval)


@app.command("check-policy")
def check_policy(policy: Path = typer.Argument(Path("policies/default.yaml"), help="Arquivo de política YAML")) -> None:
    """Valida a sintaxe e o schema de um arquivo de política YAML."""
    con = Console()
    cfg, resolved = load_policy(policy)
    con.print(f"[bold green][✓] Policy valid:[/bold green] {resolved} (v{cfg.version})")
    con.print(f"    Prompt Injection: {cfg.prompt_injection.action} (semantic={cfg.prompt_injection.semantic_enabled})")
    con.print(f"    DLP             : req={cfg.dlp.request_action}, resp={cfg.dlp.response_action}")
    con.print(f"    Tool Guard      : {cfg.tool_guard.action} (allowed={len(cfg.tool_guard.allowed_tools)} tools)")


@app.command("version")
def version_cmd() -> None:
    typer.echo(f"aegis-llm {__version__}")


if __name__ == "__main__":
    app()
