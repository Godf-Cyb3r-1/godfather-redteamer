"""Continuous coverage driver.

The agent loop is deliberately bounded per call. This driver repeats turns until
the coverage frontier closes, while keeping the safety stops that a real
engagement needs: scope expiry, wall-clock cap, cycle cap, provider failure, and
a no-progress detector. "Full coverage" means no open or inconclusive
obligations; blocked obligations are reported for human resolution, not hidden.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ContinuousCycle:
    index: int
    gaps_before: int
    gaps_after: int
    covered_before: int
    covered_after: int
    total_after: int
    result: str
    elapsed_seconds: float
    phase: str = ""
    tasks_done: int = 0
    tasks_open: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "gaps_before": self.gaps_before,
            "gaps_after": self.gaps_after,
            "covered_before": self.covered_before,
            "covered_after": self.covered_after,
            "total_after": self.total_after,
            "result": self.result[:2000],
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "phase": self.phase,
            "tasks_done": self.tasks_done,
            "tasks_open": self.tasks_open,
        }


@dataclass
class ContinuousReport:
    cycles: list[ContinuousCycle] = field(default_factory=list)
    stop_reason: str = "coverage_complete"
    elapsed_seconds: float = 0.0
    final: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    campaign: dict[str, Any] = field(default_factory=dict)

    def summary(self) -> str:
        final = self.final or {}
        campaign = self.campaign or {}
        phase = f" phase={campaign.get('phase')}" if campaign.get("phase") else ""
        return (
            f"continuous: stop={self.stop_reason} cycles={len(self.cycles)}{phase} "
            f"coverage={final.get('coverage_ratio', 0):.1%} "
            f"closed={final.get('covered', 0)}/{final.get('total', 0)} "
            f"gaps={final.get('gaps', 0)} blocked={final.get('blocked', 0)} "
            f"elapsed={self.elapsed_seconds:.0f}s"
        )

    def as_dict(self) -> dict[str, Any]:
        final = dict(self.final)
        gap_items = final.pop("gap_items", [])
        final["top_gaps"] = [
            {
                "subject": item.get("subject"),
                "property": item.get("property"),
                "status": item.get("status"),
            }
            for item in gap_items[:10]
        ]
        return {
            "stop_reason": self.stop_reason,
            "cycles": [cycle.as_dict() for cycle in self.cycles],
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "final": final,
            "campaign": self.campaign,
            "notes": self.notes,
            "summary": self.summary(),
        }


class ContinuousRunner:
    def __init__(
        self,
        loop: Any,
        coverage: Any,
        graph: Any,
        scope: Any,
        config: Any,
        max_cycles: int | None = None,
        max_wall_seconds: float | None = None,
        no_progress_limit: int | None = None,
        sleep_seconds: float | None = None,
        max_turns_per_cycle: int | None = None,
        printer: Any = None,
        campaign: Any = None,
    ):
        self.loop = loop
        self.coverage = coverage
        self.graph = graph
        self.scope = scope
        self.config = config
        self.campaign = campaign
        self.max_cycles = max(1, int(max_cycles or getattr(config, "continuous_max_cycles", 25)))
        minutes = float(getattr(config, "continuous_max_wall_minutes", 120))
        self.max_wall_seconds = float(
            max_wall_seconds if max_wall_seconds is not None else max(60.0, minutes * 60.0)
        )
        self.no_progress_limit = max(
            1, int(no_progress_limit or getattr(config, "continuous_no_progress_limit", 2))
        )
        self.sleep_seconds = max(0.0, float(
            sleep_seconds if sleep_seconds is not None else getattr(config, "continuous_sleep_seconds", 1.0)
        ))
        self.max_turns_per_cycle = max_turns_per_cycle
        self.printer = printer or (lambda _line: None)

    # ------------------------------------------------------------------ state
    def _refresh(self) -> None:
        if self.graph is None or self.coverage is None:
            return
        try:
            self.coverage.generate_from_graph(self.graph, self.scope, self.config)
        except Exception:  # noqa: BLE001 - coverage generation is best-effort
            pass

    def _state(self) -> dict[str, Any]:
        stats = self.coverage.stats() if self.coverage is not None else {}
        gaps = self.coverage.gaps(limit=10000) if self.coverage is not None else []
        by_status = stats.get("by_status") or {}
        covered = int(by_status.get("covered", 0)) + int(by_status.get("na", 0))
        blocked = int(by_status.get("blocked", 0))
        return {
            "total": int(stats.get("total", 0)),
            "covered": covered,
            "blocked": blocked,
            "gaps": len(gaps),
            "coverage_ratio": float(stats.get("coverage_ratio", 0.0)),
            "gap_items": gaps,
        }

    def _campaign_state(self) -> tuple[str, int, int]:
        if self.campaign is None:
            return "", 0, 0
        try:
            status = self.campaign.status()
        except Exception:  # noqa: BLE001
            return "", 0, 0
        counts = status.get("counts", {}).get("by_status", {}) or {}
        done = int(counts.get("done", 0)) + int(counts.get("blocked", 0)) + int(counts.get("skipped", 0))
        open_ = int(counts.get("pending", 0)) + int(counts.get("running", 0))
        return str(status.get("phase") or ""), done, open_

    def _continuation_prompt(self, state: dict[str, Any]) -> str:
        return (
            "Continue the autonomous engagement from the coverage frontier. "
            f"Closed {state['covered']}/{state['total']} obligations; "
            f"{state['gaps']} actionable open/inconclusive obligations remain; "
            f"{state['blocked']} are blocked. "
            "Work the highest-VOI actionable gaps, discover new in-scope surface, "
            "and update obligations as you go. Do not repeat covered work. "
            "If a gap cannot be tested because of scope, credentials, or missing "
            "information, mark it blocked with the reason. Do not call finish while "
            "actionable obligations remain unless every remaining item is documented "
            "as blocked or not applicable."
        )

    # -------------------------------------------------------------------- run
    def run(self, task: str) -> ContinuousReport:
        started = time.monotonic()
        report = ContinuousReport()
        self._refresh()
        state = self._state()
        if self.campaign is not None:
            try:
                self.campaign.refresh()
            except Exception:  # noqa: BLE001 - campaign refresh is best-effort
                pass
            state = self._state()
            report.campaign = self.campaign.status()
            if self.campaign.complete():
                report.final = state
                report.stop_reason = "campaign_complete"
                report.notes.append("Campaign phases and report are complete.")
                report.elapsed_seconds = time.monotonic() - started
                self._event("continuous/end", report)
                return report
        if self.campaign is None and state["total"] > 0 and state["gaps"] == 0 and state["blocked"] == 0:
            report.final = state
            report.stop_reason = "coverage_complete"
            report.elapsed_seconds = time.monotonic() - started
            self._event("continuous/end", report)
            return report
        if self.campaign is None and state["gaps"] == 0 and state["blocked"] > 0:
            report.final = state
            report.stop_reason = "blocked_remaining"
            report.notes.append("Only blocked obligations remain; human resolution is required.")
            report.elapsed_seconds = time.monotonic() - started
            self._event("continuous/end", report)
            return report

        no_progress = 0
        for index in range(1, self.max_cycles + 1):
            elapsed = time.monotonic() - started
            if elapsed >= self.max_wall_seconds:
                report.stop_reason = "max_wall_time"
                break
            if getattr(self.scope, "expired", lambda: False)():
                report.stop_reason = "scope_expired"
                report.notes.append("The authorization scope expired; stopping is mandatory.")
                break

            if self.campaign is not None:
                try:
                    self.campaign.refresh()
                except Exception:  # noqa: BLE001
                    pass
                if self.campaign.complete():
                    report.stop_reason = "campaign_complete"
                    report.notes.append("Campaign phases and report are complete.")
                    break
            before = self._state()
            before_campaign = self._campaign_state()
            if index == 1:
                prompt = task
            elif self.campaign is not None:
                prompt = self.campaign.continuation_prompt()
            else:
                prompt = self._continuation_prompt(before)
            cycle_started = time.monotonic()
            result = self.loop.run(prompt, max_turns=self.max_turns_per_cycle)
            self._refresh()
            after = self._state()
            phase, tasks_done, tasks_open = self._campaign_state()
            cycle = ContinuousCycle(
                index=index,
                gaps_before=before["gaps"],
                gaps_after=after["gaps"],
                covered_before=before["covered"],
                covered_after=after["covered"],
                total_after=after["total"],
                result=str(result),
                elapsed_seconds=time.monotonic() - cycle_started,
                phase=phase,
                tasks_done=tasks_done,
                tasks_open=tasks_open,
            )
            report.cycles.append(cycle)
            self._event("continuous/cycle", cycle)
            self.printer(
                f"[continuous] cycle {index}: phase {cycle.phase or '-'} "
                f"gaps {cycle.gaps_before}->{cycle.gaps_after}, "
                f"closed {cycle.covered_before}->{cycle.covered_after}/{cycle.total_after}"
            )
            if self.campaign is not None and self.campaign.complete():
                report.stop_reason = "campaign_complete"
                report.notes.append("Campaign phases and report are complete.")
                break

            if "Provider error:" in str(result):
                report.stop_reason = "provider_error"
                break
            if self.campaign is None and after["total"] == 0:
                report.stop_reason = "no_obligations"
                report.notes.append(
                    "No coverage obligations were generated; seed the graph with recon or an in-scope URL first."
                )
                break
            if self.campaign is None and after["gaps"] == 0:
                report.stop_reason = "coverage_complete" if after["blocked"] == 0 else "blocked_remaining"
                if after["blocked"]:
                    report.notes.append("Coverage frontier closed except blocked obligations.")
                break

            after_campaign = self._campaign_state()
            campaign_progressed = (
                after_campaign[1] > before_campaign[1]
                or after_campaign[0] != before_campaign[0]
            )
            progressed = (
                after["covered"] > before["covered"]
                or after["gaps"] < before["gaps"]
                or after["total"] > before["total"]
                or campaign_progressed
            )
            if progressed:
                no_progress = 0
            else:
                no_progress += 1
            if no_progress >= self.no_progress_limit:
                report.stop_reason = "no_progress"
                report.notes.append(
                    f"No coverage progress after {self.no_progress_limit} cycle(s); "
                    "the remaining frontier needs a human decision or a new capability."
                )
                break
            if self.sleep_seconds:
                time.sleep(self.sleep_seconds)
        else:
            report.stop_reason = "max_cycles"

        report.final = self._state()
        if self.campaign is not None:
            try:
                report.campaign = self.campaign.status()
            except Exception:  # noqa: BLE001
                pass
        report.elapsed_seconds = time.monotonic() - started
        self._event("continuous/end", report)
        return report

    def _event(self, event_type: str, payload: Any) -> None:
        try:
            self.loop.session.append(event_type, payload.as_dict() if hasattr(payload, "as_dict") else payload)
        except Exception:  # noqa: BLE001 - event logging must not break the engagement
            pass
