"""Wspólne narzędzia testów: sztuczny agent zamiast prawdziwego Claude (bez kosztów i bez sieci)."""
import asyncio
import time

from aplikacja import konfig
from claude_agent_sdk import AssistantMessage, ResultMessage, TextBlock, ToolUseBlock


def sztuczny_agent(pdf=True, opoznienie=0.0, wyjatek=None, podtyp="success", blad=False, przechwyc=None, md=False):
    """Zamiennik zadania.query: zwraca asynchroniczny generator wiadomości jak prawdziwy agent."""
    liczba = {"n": 0}

    async def query(prompt, options):
        liczba["n"] += 1
        if przechwyc is not None:
            przechwyc.append({"prompt": prompt, "options": options})
        yield AssistantMessage(content=[TextBlock(text="Zaczynam audyt")], model="m")
        yield AssistantMessage(content=[ToolUseBlock(id="1", name="Bash", input={"command": "ls"})], model="m")
        if opoznienie:
            await asyncio.sleep(opoznienie)
        if wyjatek:
            raise wyjatek
        if pdf:
            nazwa = f"2026-11-23-test-{time.time_ns()}.pdf"
            (konfig.AUDYTY / nazwa).write_bytes(b"%PDF-1.4 sztuczny")
            if md:
                (konfig.AUDYTY / nazwa).with_suffix(".md").write_text("# Audyt testowy\n\n| A | B |\n|---|---|\n| 1 | 2 |\n\nTekst.\n", encoding="utf-8")
        yield ResultMessage(subtype=podtyp, duration_ms=1, duration_api_ms=1, is_error=blad, num_turns=2, session_id="s",
                            total_cost_usd=0.12, result="Gotowe: audyt zapisany")
    return query
