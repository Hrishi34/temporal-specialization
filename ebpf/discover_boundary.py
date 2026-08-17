#!/usr/bin/env python3
"""
Boundary Discovery Orchestrator

Standalone script that ties together the eBPF tracer, phase detector,
and boundary resolver to automatically discover the serving-phase
entry function of a running server application.

Usage:
    # Trace by process name (auto-selects parent PID)
    sudo python3 -m ebpf.discover_boundary --name httpd --binary /path/to/httpd

    # Trace a specific PID
    sudo python3 -m ebpf.discover_boundary --pid <PID> --binary /path/to/app

    # With callgraph validation
    sudo python3 -m ebpf.discover_boundary --name httpd --binary /path/to/httpd \
        --callgraph callgraphs/httpd.apr.svf.new.type.fp.wglobal.cfg

Output:
    JSON object with discovered boundary function and metadata.
"""

import os
import sys
import json
import time
import signal
import logging
import argparse
import subprocess

# Ensure project root is importable
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
sys.path.insert(0, PROJECT_ROOT)
sys.path.insert(0, os.path.join(PROJECT_ROOT, 'python-utils'))

from ebpf.tracer import SyscallTracer
from ebpf.phase_detector import PhaseDetector
from ebpf.boundary_resolver import (
    resolve_boundary_from_stack,
    load_callgraph_functions,
)
from ebpf.syscall_classifier import get_serve_trigger_syscalls

logger = logging.getLogger("discover_boundary")


def build_syscall_maps():
    """
    Build syscall_nr -> name and name -> syscall_nr mappings
    using the project's existing syscall module.
    """
    import syscall as syscall_mod
    translator = syscall_mod.Syscall(logger)
    nr_to_name = translator.createMap()
    name_to_nr = translator.getInverseMap()
    return nr_to_name, name_to_nr


def get_serve_trigger_nrs(name_to_nr):
    """Convert serve trigger syscall names to numbers."""
    trigger_nrs = set()
    for name in get_serve_trigger_syscalls():
        if name in name_to_nr:
            trigger_nrs.add(name_to_nr[name])
    return trigger_nrs


def resolve_pid_by_name(process_name, trace_workers=False):
    """
    Find the target PID for a named process.

    Server applications like httpd/nginx fork multiple processes.
    By default, returns the parent (oldest) PID — the master process.
    With trace_workers=True, returns the first worker (child) PID.

    Args:
        process_name: name of the process (e.g., "httpd", "nginx")
        trace_workers: if True, return a worker PID instead of master

    Returns:
        int: selected PID

    Raises:
        RuntimeError: if the process is not found
    """
    try:
        result = subprocess.run(
            ["pidof", process_name],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode != 0 or not result.stdout.strip():
            raise RuntimeError(f"No process found with name '{process_name}'")

        pids = [int(p) for p in result.stdout.strip().split()]
    except FileNotFoundError:
        # pidof not available, try pgrep
        result = subprocess.run(
            ["pgrep", "-x", process_name],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode != 0 or not result.stdout.strip():
            raise RuntimeError(f"No process found with name '{process_name}'")
        pids = [int(p) for p in result.stdout.strip().split()]

    if len(pids) == 1:
        logger.info("Found single PID %d for '%s'", pids[0], process_name)
        return pids[0]

    # Multiple PIDs — find parent vs workers.
    # The parent PID is the one whose PPID is NOT in the pid list
    # (i.e., its parent is init/systemd, not another instance).
    pid_set = set(pids)
    parent_pids = []
    child_pids = []

    for pid in pids:
        try:
            with open(f"/proc/{pid}/stat", 'r') as f:
                stat = f.read().split()
                ppid = int(stat[3])  # 4th field is PPID
            if ppid not in pid_set:
                parent_pids.append(pid)
            else:
                child_pids.append(pid)
        except (FileNotFoundError, IndexError, ValueError):
            continue

    if trace_workers and child_pids:
        selected = child_pids[0]
        logger.info(
            "Found %d PIDs for '%s'. Selected worker PID %d "
            "(parent PIDs: %s, worker PIDs: %s)",
            len(pids), process_name, selected, parent_pids, child_pids
        )
    elif parent_pids:
        selected = parent_pids[0]
        logger.info(
            "Found %d PIDs for '%s'. Selected parent PID %d "
            "(parent PIDs: %s, worker PIDs: %s)",
            len(pids), process_name, selected, parent_pids, child_pids
        )
    else:
        # Fallback: pick the smallest (oldest) PID
        selected = min(pids)
        logger.warning(
            "Could not determine parent/child for '%s'. "
            "Using smallest PID %d from %s",
            process_name, selected, pids
        )

    return selected


def discover(pid, binary_path, callgraph_path=None,
             window_size=2.0, slide_step=0.5,
             threshold=0.3, stability=3, timeout=120.0):
    """
    Run the full boundary discovery pipeline.

    Args:
        pid: target process PID
        binary_path: path to the application binary (for symbol resolution)
        callgraph_path: optional path to callgraph file for validation
        window_size: detection window size in seconds
        slide_step: detection slide step in seconds
        threshold: serve-score threshold
        stability: consecutive windows needed above threshold
        timeout: max detection time in seconds

    Returns:
        dict with discovery results
    """
    # Build syscall maps
    nr_to_name, name_to_nr = build_syscall_maps()
    trigger_nrs = get_serve_trigger_nrs(name_to_nr)

    logger.info("Built syscall map with %d entries", len(nr_to_name))
    logger.info("Serve-trigger syscall numbers: %s", trigger_nrs)

    # Load callgraph functions for validation (if provided)
    callgraph_functions = None
    if callgraph_path:
        callgraph_functions = load_callgraph_functions(callgraph_path)

    # Start the eBPF tracer
    tracer = SyscallTracer(
        target_pid=pid,
        syscall_map=nr_to_name,
        serve_trigger_nrs=trigger_nrs,
    )

    try:
        tracer.start()
    except Exception as e:
        logger.error("Failed to start tracer: %s", e)
        logger.error("Make sure you're running with sudo / root privileges")
        return {"error": str(e)}

    # Run phase detection
    detector = PhaseDetector(
        tracer=tracer,
        syscall_map=nr_to_name,
        window_size_s=window_size,
        slide_step_s=slide_step,
        serve_threshold=threshold,
        stability_count=stability,
        timeout_s=timeout,
    )

    start_time = time.time()
    logger.info("Starting phase detection for PID %d...", pid)
    logger.info("Send requests to the application to trigger the serving phase.")

    transition = detector.detect_transition()

    if transition is None:
        tracer.stop()
        return {
            "status": "timeout",
            "message": f"No phase transition detected within {timeout}s",
            "score_history": detector.get_score_history(),
        }

    elapsed = time.time() - start_time
    logger.info("Transition detected after %.1fs", elapsed)

    # Wait briefly for stack capture to complete
    time.sleep(1.0)

    # Resolve boundary from captured stack
    result = {
        "status": "detected",
        "boundary_function": None,
        "serving_entry": None,
        "transition_time_s": round(elapsed, 2),
        "score_history": detector.get_score_history()[-20:],
        "init_syscalls_seen": sorted(transition.init_syscalls_seen),
        "serve_syscalls_seen": sorted(transition.serve_syscalls_seen),
    }

    if tracer.captured_stacks:
        stack_info = tracer.captured_stacks[-1]  # most recent
        frames = stack_info['frames']

        boundary_result = resolve_boundary_from_stack(
            frames=frames,
            binary_path=binary_path,
            callgraph_functions=callgraph_functions,
        )

        result["boundary_function"] = boundary_result["boundary_function"]
        result["serving_entry"] = boundary_result["serving_entry"]
        result["full_stack"] = boundary_result["full_stack"]
        result["confidence"] = boundary_result["confidence"]
        result["trigger_syscall"] = stack_info["syscall_name"]

        logger.info("Boundary function: %s", result["boundary_function"])
        logger.info("Serving entry: %s", result["serving_entry"])
        logger.info("Confidence: %.2f", result["confidence"])
    else:
        logger.warning(
            "Phase transition detected but no stack trace was captured. "
            "This may happen if the serve-indicator syscall was too fast. "
            "Try increasing the stability count or re-running."
        )
        result["status"] = "detected_no_stack"
        result["message"] = "Transition detected but stack capture failed"

    tracer.stop()
    return result


def main():
    parser = argparse.ArgumentParser(
        description="eBPF-based dynamic phase boundary discovery",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Discover boundary by process name (auto-selects parent PID)
  sudo python3 -m ebpf.discover_boundary --name httpd \\
      --binary ./binaries/httpd/httpd

  # Discover boundary for a specific PID
  sudo python3 -m ebpf.discover_boundary --pid 12345 \\
      --binary ./binaries/httpd/httpd

  # Trace a worker process instead of the parent
  sudo python3 -m ebpf.discover_boundary --name httpd --trace-workers \\
      --binary ./binaries/httpd/httpd

  # With callgraph validation
  sudo python3 -m ebpf.discover_boundary --name httpd \\
      --binary ./binaries/httpd/httpd \\
      --callgraph callgraphs/httpd.apr.svf.new.type.fp.wglobal.cfg

  # Custom detection parameters
  sudo python3 -m ebpf.discover_boundary --name nginx \\
      --binary ./binaries/nginx/nginx \\
      --window 3.0 --threshold 0.4 --stability 4 --timeout 60
        """
    )

    # PID selection: either --pid or --name (at least one required)
    pid_group = parser.add_mutually_exclusive_group(required=True)
    pid_group.add_argument("--pid", type=int, default=None,
                           help="PID of the target process to trace")
    pid_group.add_argument("--name", type=str, default=None,
                           help="Process name (e.g., 'httpd'). Auto-selects "
                                "the parent PID when multiple instances exist.")

    parser.add_argument("--trace-workers", action="store_true", default=False,
                        help="When using --name, trace a worker process "
                             "instead of the parent (default: trace parent)")
    parser.add_argument("--binary", type=str, required=True,
                        help="Path to the application binary (for symbol resolution)")
    parser.add_argument("--callgraph", type=str, default=None,
                        help="Path to callgraph file for function validation")

    # Detection parameters
    parser.add_argument("--window", type=float, default=2.0,
                        help="Sliding window size in seconds (default: 2.0)")
    parser.add_argument("--step", type=float, default=0.5,
                        help="Slide step in seconds (default: 0.5)")
    parser.add_argument("--threshold", type=float, default=0.3,
                        help="Serve-score threshold (default: 0.3)")
    parser.add_argument("--stability", type=int, default=3,
                        help="Consecutive above-threshold windows needed (default: 3)")
    parser.add_argument("--timeout", type=float, default=120.0,
                        help="Max detection time in seconds (default: 120)")

    # Output
    parser.add_argument("--output", type=str, default=None,
                        help="Write result JSON to file (default: stdout)")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Enable verbose debug logging")

    args = parser.parse_args()

    # Setup logging
    level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)-8s] %(name)s: %(message)s",
        stream=sys.stderr,  # logs go to stderr, JSON result goes to stdout
    )

    # Resolve PID
    if args.name:
        try:
            target_pid = resolve_pid_by_name(args.name, args.trace_workers)
        except RuntimeError as e:
            logger.error("%s", e)
            sys.exit(1)
    else:
        target_pid = args.pid

    # Verify PID exists
    if not os.path.exists(f"/proc/{target_pid}"):
        logger.error("Process with PID %d does not exist", target_pid)
        sys.exit(1)

    # Verify binary exists
    if not os.path.isfile(args.binary):
        logger.error("Binary not found: %s", args.binary)
        sys.exit(1)

    logger.info("Target PID: %d", target_pid)

    # Run discovery
    result = discover(
        pid=target_pid,
        binary_path=args.binary,
        callgraph_path=args.callgraph,
        window_size=args.window,
        slide_step=args.step,
        threshold=args.threshold,
        stability=args.stability,
        timeout=args.timeout,
    )

    # Include the PID used in the output
    result["traced_pid"] = target_pid

    # Output result as JSON
    result_json = json.dumps(result, indent=2, default=str)

    if args.output:
        with open(args.output, 'w') as f:
            f.write(result_json + "\n")
        logger.info("Result written to %s", args.output)
    else:
        print(result_json)


if __name__ == "__main__":
    main()
