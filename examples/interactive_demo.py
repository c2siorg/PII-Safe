#!/usr/bin/env python3
"""
Interactive PII-Safe Demo
Type in text with PII, see it get sanitized in real-time.
"""

import json
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

# Add src to path
import sys
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from pii_safe.core.service import PiiSafeService
from pii_safe.core.models import TransformationRecord

console = Console()


def print_header():
    """Print the welcome header."""
    console.print(
        Panel(
            "[bold cyan]PII-Safe Interactive Demo[/]\n"
            "[yellow]Test PII Detection & Sanitization[/]\n\n"
            "[dim]Type text containing PII (emails, phones, IPs, SSNs, etc.)[/]\n"
            "[dim]Commands: [bold]help[/], [bold]context[/], [bold]quit[/][/]",
            border_style="cyan",
            title="🛡️ Welcome",
        )
    )


def print_help():
    """Print help information."""
    help_text = """
[bold cyan]Commands:[/]
  [bold]analyze[/]     - Sanitize with 'analysis' context (default)
  [bold]export[/]      - Sanitize with 'export' context (restrictive)
  [bold]storage[/]     - Sanitize with 'storage' context (moderate)
  [bold]context[/]     - Show context differences
  [bold]help[/]        - Show this help
  [bold]quit[/]        - Exit

[bold cyan]Example Inputs:[/]
  • Email: alice@example.com, Phone: 555-1234
  • SSN: 123-45-6789, IP: 192.168.1.1
  • User bob at 10.0.0.5 with card 4111-1111-1111-1111
  • {"email": "john@test.com", "ip": "203.0.113.1"}
    """
    console.print(help_text)


def print_context_info():
    """Show context difference."""
    table = Table(title="Policy Contexts", show_header=True, header_style="bold cyan")
    table.add_column("Context", style="cyan")
    table.add_column("Behavior", style="green")
    table.add_column("Use Case")

    table.add_row(
        "[bold]analysis[/]",
        "Pseudonymize PII\nRedact sensitive",
        "Data exploration, reporting",
    )
    table.add_row(
        "[bold]storage[/]",
        "Block risky PII\nModerate safeguards",
        "Database storage",
    )
    table.add_row(
        "[bold]export[/]",
        "Block most PII\nHigh-friction",
        "External sharing, compliance",
    )

    console.print(table)


def display_result(
    original: str,
    sanitized: str,
    transformations: list[TransformationRecord],
    blocked: bool,
    privacy_score: float,
    context: str,
):
    """Display sanitization results."""
    if blocked:
        console.print(
            Panel(
                "[bold red]⛔ BLOCKED[/]\n"
                "[yellow]This operation is blocked by policy.[/]\n\n"
                "[dim]Reason: Sensitive PII doesn't meet 'export' context requirements[/]",
                border_style="red",
                title="Policy Decision",
            )
        )
        return

    # Show transformation summary
    console.print("\n[bold]Transformations:[/]")
    if transformations:
        for t in transformations:
            action_color = {
                "pseudonymize": "cyan",
                "redact": "red",
                "allow": "green",
                "block": "red",
            }.get(t.action.value, "white")

            console.print(
                f"  [dim]•[/] [{action_color}]{t.entity_type}[/] "
                f"→ {t.action.value.upper()} at [dim]{t.field_path}[/]"
            )
    else:
        console.print("  [dim]No PII detected[/]")

    # Show before/after (full content)
    original_text = (
        original
        if isinstance(original, str)
        else json.dumps(original, indent=2)
    )
    sanitized_text = (
        sanitized
        if isinstance(sanitized, str)
        else json.dumps(sanitized, indent=2)
    )

    console.print("\n[bold]Before:[/]")
    console.print(f"[red]{original_text}[/]\n")
    
    console.print("[bold]After:[/]")
    console.print(f"[green]{sanitized_text}[/]")

    # Show privacy score
    score_color = (
        "green" if privacy_score < 0.3 else "yellow" if privacy_score < 0.6 else "red"
    )
    console.print(
        f"\n[bold]Privacy Score:[/] [{score_color}]{privacy_score:.2f}[/] "
        f"[dim](0=safe, 1=risky)[/]\n"
    )


def main():
    """Main interactive demo loop."""
    service = PiiSafeService()
    current_context = "analysis"
    incident_id = "interactive-demo"

    print_header()

    while True:
        try:
            console.print()
            user_input = console.input(
                f"[cyan]📝[/] [{current_context}] Enter text or command: "
            ).strip()

            if not user_input:
                continue

            # Handle commands
            if user_input.lower() == "quit":
                console.print("[yellow]👋 Goodbye![/]")
                break

            if user_input.lower() == "help":
                print_help()
                continue

            if user_input.lower() == "context":
                print_context_info()
                continue

            # Switch contexts
            if user_input.lower() in ["analysis", "storage", "export"]:
                current_context = user_input.lower()
                console.print(
                    f"[cyan]✓[/] Switched to [bold]{current_context}[/] context"
                )
                continue

            # Sanitize input
            try:
                # Try to parse as JSON first
                if user_input.startswith("{"):
                    content = json.loads(user_input)
                else:
                    content = user_input

                result = service.sanitize(content, current_context, incident_id)

                display_result(
                    original=content,
                    sanitized=result.sanitized_content,
                    transformations=result.transformations,
                    blocked=result.blocked,
                    privacy_score=result.privacy_score,
                    context=current_context,
                )

            except json.JSONDecodeError:
                console.print(
                    "[red]❌ Invalid JSON format. Try: {\"email\": \"test@example.com\"}[/]"
                )
            except Exception as e:
                console.print(f"[red]Error: {str(e)}[/]")

        except KeyboardInterrupt:
            console.print("\n[yellow]👋 Goodbye![/]")
            break
        except EOFError:
            console.print("\n[yellow]👋 Goodbye![/]")
            break


if __name__ == "__main__":
    main()
