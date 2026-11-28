"""
vibesec/engine/watchdog.py - Latency Budget & Process Group Watchdog Supervisor.
Guarantees <60s hard ceiling with adaptive budgets and zero orphan processes.
"""
from __future__ import annotations
import asyncio
import logging
import os
import signal
import time
from typing import Optional, Tuple

logger = logging.getLogger("vibesec.engine.watchdog")


class LatencyBudgetGuard:
    """Manages adaptive latency budgets and watchdog deadlines."""

    def __init__(
        self, global_budget_seconds: float = 60.0, reserve_seconds: float = 7.0
    ):
        self.global_budget = global_budget_seconds
        self.reserve = reserve_seconds
        self.start_time = time.monotonic()

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.start_time

    @property
    def remaining_global(self) -> float:
        return max(0.0, self.global_budget - self.elapsed)

    def compute_engine_timeout(self, max_engine_budget: float) -> float:
        """Calculates adaptive timeout reserving time for triage and export."""
        available = max(0.5, self.remaining_global - self.reserve)
        return min(max_engine_budget, available)


async def run_subprocess_with_watchdog(
    cmd: list[str],
    timeout_seconds: float,
    cwd: Optional[str] = None,
    env: Optional[dict[str, str]] = None,
) -> Tuple[int, bytes, bytes, bool]:
    """
    Executes a subprocess inside a dedicated process group.
    On timeout, cleanly kills the entire process tree via SIGKILL.
    Returns: (returncode, stdout, stderr, timed_out)
    """
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=cwd,
        env=env,
        start_new_session=True,  # Crucial: assigns new PGID = proc.pid
    )
    timed_out = False
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=timeout_seconds
        )
        return proc.returncode or 0, stdout, stderr, False
    except asyncio.TimeoutError:
        timed_out = True
        logger.warning(
            "Process %s exceeded budget of %.1fs; terminating process group",
            cmd[0],
            timeout_seconds,
        )
        # Try psutil tree kill first if available
        killed_via_psutil = False
        try:
            import psutil
            parent = psutil.Process(proc.pid)
            children = parent.children(recursive=True)
            for child in children:
                try:
                    child.kill()
                except Exception:
                    pass
            parent.kill()
            killed_via_psutil = True
        except Exception:
            pass

        if not killed_via_psutil:
            try:
                pgid = os.getpgid(proc.pid)
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except Exception as exc:
                logger.error("Error killing process group: %s", exc)

        try:
            await asyncio.wait_for(proc.wait(), timeout=2.0)
        except Exception:
            pass
        return (
            -1,
            b"",
            f"Execution timed out after {timeout_seconds:.1f}s".encode(),
            True,
        )
