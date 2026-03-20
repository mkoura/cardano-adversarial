"""FuzzReport and markdown summary generation."""

from __future__ import annotations

from cardano_adversarial.observation.recorder import FuzzEvent
from cardano_adversarial.observation.recorder import NodeResponseRecorder


class FuzzReport:
    """Immutable snapshot of a completed fuzzing run."""

    def __init__(self, recorder: NodeResponseRecorder) -> None:
        self._summary = recorder.summary()
        self._events = list(recorder.events)

    def interesting_events(self) -> list[FuzzEvent]:
        """Return events flagged as interesting (e.g. unexpected acceptances)."""
        return [e for e in self._events if e.interesting]

    def to_markdown_summary(self) -> str:
        s = self._summary
        lines = [
            "# Fuzz Run Summary",
            "",
            f"- **Total submissions**: {s['total']}",
            f"- **Accepted (unexpected)**: {s['accepted']}",
            f"- **Rejected**: {s['rejected']}",
            f"- **Interesting events**: {s['interesting']}",
            "",
            "## Results by Category",
            "",
            "| Category | Count |",
            "|---|---|",
        ]
        for cat, count in sorted(s.get("by_category", {}).items()):
            lines.append(f"| {cat} | {count} |")

        if self.interesting_events():
            lines += [
                "",
                "## Interesting Events",
                "",
            ]
            for ev in self.interesting_events():
                lines.append(
                    f"- **{ev.spec.subcategory}**: "
                    f"accepted={ev.result.accepted}, "
                    f"rejection={ev.result.rejection_reason!r}"
                )

        return "\n".join(lines) + "\n"
