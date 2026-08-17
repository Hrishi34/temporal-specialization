"""
Phase Detector

Implements a sliding-window algorithm over syscall events to detect
the transition from initialization phase to serving phase.

Uses the syscall_classifier scoring function to evaluate each window
and detects the transition when the score exceeds a threshold for
a configurable number of consecutive windows.
"""

import time
import logging
import collections

from . import syscall_classifier

logger = logging.getLogger(__name__)


class PhaseTransition:
    """Result of a successful phase transition detection."""

    def __init__(self, transition_time_ns, score, window_scores,
                 init_syscalls_seen, serve_syscalls_seen):
        self.transition_time_ns = transition_time_ns
        self.score = score
        self.window_scores = window_scores
        self.init_syscalls_seen = init_syscalls_seen
        self.serve_syscalls_seen = serve_syscalls_seen

    def to_dict(self):
        return {
            "transition_time_ns": self.transition_time_ns,
            "final_score": self.score,
            "window_scores": self.window_scores[-10:],  # last 10 scores
            "init_syscalls_seen": sorted(self.init_syscalls_seen),
            "serve_syscalls_seen": sorted(self.serve_syscalls_seen),
        }


class PhaseDetector:
    """
    Sliding-window phase detector.

    Monitors a stream of syscall events and detects when the application
    transitions from initialization to serving phase.

    Algorithm:
        1. Collect syscalls in a rolling window of `window_size_s` seconds
        2. Score each window using syscall_classifier.score_window()
        3. Track how many consecutive windows score above `serve_threshold`
        4. Transition is detected when consecutive count >= `stability_count`
    """

    def __init__(self, tracer, syscall_map,
                 window_size_s=2.0,
                 slide_step_s=0.5,
                 serve_threshold=0.3,
                 stability_count=3,
                 timeout_s=120.0):
        """
        Args:
            tracer: SyscallTracer instance (already started)
            syscall_map: dict mapping syscall_nr (int) -> name (str)
            window_size_s: sliding window duration in seconds
            slide_step_s: time between window evaluations
            serve_threshold: score threshold to consider a window as "serving"
            stability_count: consecutive above-threshold windows needed
            timeout_s: max time to wait for transition before giving up
        """
        self.tracer = tracer
        self.syscall_map = syscall_map
        self.window_size_s = window_size_s
        self.slide_step_s = slide_step_s
        self.serve_threshold = serve_threshold
        self.stability_count = stability_count
        self.timeout_s = timeout_s

        # Internal state
        self._consecutive_serve = 0
        self._window_scores = []
        self._all_init_syscalls = set()
        self._all_serve_syscalls = set()

    def detect_transition(self):
        """
        Block until a phase transition is detected or timeout occurs.

        Returns:
            PhaseTransition if detected, None if timeout
        """
        start_time = time.time()
        logger.info(
            "Phase detection started (window=%.1fs, step=%.1fs, "
            "threshold=%.2f, stability=%d, timeout=%.0fs)",
            self.window_size_s, self.slide_step_s,
            self.serve_threshold, self.stability_count, self.timeout_s
        )

        while True:
            elapsed = time.time() - start_time
            if elapsed > self.timeout_s:
                logger.warning(
                    "Phase detection timed out after %.1fs. "
                    "Scores so far: %s", elapsed, self._window_scores[-10:]
                )
                return None

            # Wait for the next evaluation step
            time.sleep(self.slide_step_s)

            # Collect events in the current window
            window_start_ns = int((time.time() - self.window_size_s) * 1e9)
            # Use monotonic ns from eBPF: ktime_get_ns()
            # We approximate by using relative offsets
            events = self.tracer.get_all_events()

            if not events:
                logger.debug("No events in buffer yet, waiting...")
                continue

            # Extract events in the recent window
            # ktime_get_ns uses CLOCK_MONOTONIC, so we compute relative
            latest_ts = events[-1].timestamp_ns
            window_cutoff = latest_ts - int(self.window_size_s * 1e9)

            window_events = [e for e in events if e.timestamp_ns >= window_cutoff]

            if not window_events:
                continue

            # Count syscalls by name
            syscall_counts = collections.Counter()
            for event in window_events:
                name = self.syscall_map.get(event.syscall_nr,
                                            f"syscall_{event.syscall_nr}")
                syscall_counts[name] += 1

            # Score the window
            score = syscall_classifier.score_window(syscall_counts)
            self._window_scores.append(score)

            # Track init/serve syscalls seen across all windows
            summary = syscall_classifier.summarize_window(syscall_counts)
            for name in summary["init_syscalls"]:
                self._all_init_syscalls.add(name)
            for name in summary["serve_syscalls"]:
                self._all_serve_syscalls.add(name)

            logger.debug(
                "Window score=%.3f (init=%d, serve=%d, events=%d) "
                "consecutive=%d/%d",
                score, summary["init_count"], summary["serve_count"],
                len(window_events), self._consecutive_serve,
                self.stability_count
            )

            # Check for transition
            if score >= self.serve_threshold:
                self._consecutive_serve += 1
            else:
                self._consecutive_serve = 0

            if self._consecutive_serve >= self.stability_count:
                logger.info(
                    "Phase transition detected! Score=%.3f, "
                    "after %.1fs, %d consecutive serve windows",
                    score, elapsed, self._consecutive_serve
                )

                # Arm stack capture on the tracer
                self.tracer.arm_stack_capture()

                # Give a moment for the stack to be captured
                time.sleep(0.5)

                return PhaseTransition(
                    transition_time_ns=events[-1].timestamp_ns,
                    score=score,
                    window_scores=list(self._window_scores),
                    init_syscalls_seen=set(self._all_init_syscalls),
                    serve_syscalls_seen=set(self._all_serve_syscalls),
                )

    def get_current_score(self):
        """Return the most recent window score, or None if not yet computed."""
        if self._window_scores:
            return self._window_scores[-1]
        return None

    def get_score_history(self):
        """Return all computed window scores."""
        return list(self._window_scores)
