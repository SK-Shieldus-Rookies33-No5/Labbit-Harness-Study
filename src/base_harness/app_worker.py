"""Worker prompt composition."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class WorkerPromptParts:
    """Worker system prompt split by volatility so stable parts form a shared cache prefix.

    Join order: static layers -> static skills -> run constants -> per-intent blocks.
    """

    static_layers: str
    static_skills: tuple[str, ...] = ()
    run_notes: tuple[str, ...] = ()
    intent_blocks: tuple[str, ...] = ()

    def system(self) -> str:
        return "\n\n".join(
            (self.static_layers, *self.static_skills, *self.run_notes, *self.intent_blocks)
        )
