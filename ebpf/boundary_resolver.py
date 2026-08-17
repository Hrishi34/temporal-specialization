"""
Boundary Resolver

Resolves a captured user-space stack trace into a function name
that represents the phase boundary (the function that starts the
serving phase).

Uses /proc/PID/maps and dynamic symbol tables (nm -D) to map
instruction pointers to function names. For stripped modules,
uses callgraph-based inference to identify the boundary function.
"""

import os
import re
import sys
import logging
import subprocess

logger = logging.getLogger(__name__)

# Library prefixes to skip when walking the stack looking for application frames.
# We want the first frame that belongs to the APPLICATION, not libc/libraries.
LIBRARY_PATTERNS = [
    r"libc[\.-]",
    r"libc\.so",
    r"libpthread[\.-]",
    r"libdl[\.-]",
    r"ld-linux",
    r"ld-\d",
    r"linux-vdso",
    r"libm[\.-]",
    r"librt[\.-]",
    r"libresolv[\.-]",
    r"libcrypt[\.-]",
    r"libnsl[\.-]",
    r"libnss_",
    r"libgcc_s[\.-]",
    r"libapr[\.-]",
    r"libaprutil[\.-]",
    r"libpcre",
    r"libexpat",
    r"libselinux",
    r"libuuid",
    r"libssl",
    r"libcrypto",
    r"libz[\.-]",
]

# Compiled regex
_LIB_RE = re.compile("|".join(LIBRARY_PATTERNS))

# Cache for symbol tables: binary_path -> sorted list of (addr, name)
_symbol_cache = {}


def is_library_path(path):
    """Check if a mapped file path is a system library."""
    if not path:
        return True
    return bool(_LIB_RE.search(os.path.basename(path)))


def is_library_frame(symbol_str):
    """
    Check if a symbol string represents a library (non-application) frame.

    Args:
        symbol_str: symbol string from BCC's sym() call or our resolver

    Returns:
        True if the frame is from a system library (should be skipped)
    """
    if not symbol_str or symbol_str == "[unknown]":
        return True
    return bool(_LIB_RE.search(symbol_str))


def extract_function_name(symbol_str):
    """
    Extract the bare function name from a symbol string.

    Args:
        symbol_str: raw symbol string

    Returns:
        Clean function name string
    """
    if not symbol_str:
        return "[unknown]"

    name = symbol_str.strip()
    if " [" in name:
        name = name[:name.index(" [")]
    if "+" in name:
        name = name[:name.index("+")]

    return name.strip()


def _parse_proc_maps(pid):
    """
    Parse /proc/PID/maps to get memory mappings.

    Returns:
        list of dicts with keys: start, end, perms, offset, path
    """
    mappings = []
    maps_path = f"/proc/{pid}/maps"

    if not os.path.exists(maps_path):
        logger.warning("/proc/%d/maps not found", pid)
        return mappings

    try:
        with open(maps_path, 'r') as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) < 6:
                    continue

                addr_range = parts[0].split('-')
                mappings.append({
                    'start': int(addr_range[0], 16),
                    'end': int(addr_range[1], 16),
                    'perms': parts[1],
                    'offset': int(parts[2], 16),
                    'path': parts[5] if len(parts) >= 6 else '',
                })
    except PermissionError:
        logger.warning("Permission denied reading /proc/%d/maps", pid)

    return mappings


def _load_symbols(binary_path):
    """
    Load the symbol table from a binary using nm (all flags).

    Returns:
        sorted list of (address, name) tuples, sorted by address
    """
    if binary_path in _symbol_cache:
        return _symbol_cache[binary_path]

    symbols = []

    if not os.path.isfile(binary_path):
        _symbol_cache[binary_path] = symbols
        return symbols

    # Try multiple nm flags
    for flags in [["--defined-only", "-n", "-D"],
                  ["--defined-only", "-n"]]:
        try:
            cmd = ["nm"] + flags + [binary_path]
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                for line in result.stdout.strip().split('\n'):
                    parts = line.split()
                    if len(parts) >= 3:
                        try:
                            addr = int(parts[0], 16)
                            sym_type = parts[1]
                            name = parts[2]
                            if sym_type in ('T', 't', 'W', 'w'):
                                symbols.append((addr, name))
                        except ValueError:
                            continue
        except (subprocess.TimeoutExpired, FileNotFoundError):
            continue

    # Sort and deduplicate
    symbols.sort(key=lambda x: x[0])
    if symbols:
        deduped = [symbols[0]]
        for addr, name in symbols[1:]:
            if addr != deduped[-1][0]:
                deduped.append((addr, name))
            else:
                deduped[-1] = (addr, name)
        symbols = deduped

    _symbol_cache[binary_path] = symbols
    if symbols:
        logger.info("Loaded %d symbols from %s", len(symbols), binary_path)
    else:
        logger.debug("No symbols found in %s", binary_path)
    return symbols


def _find_symbol(symbols, offset):
    """Binary search for the symbol containing the given offset."""
    if not symbols:
        return None

    lo, hi = 0, len(symbols) - 1
    if offset < symbols[0][0]:
        return None

    while lo <= hi:
        mid = (lo + hi) // 2
        if symbols[mid][0] <= offset:
            lo = mid + 1
        else:
            hi = mid - 1

    if hi >= 0:
        return symbols[hi][1]
    return None


def _find_mapping_for_addr(mappings, addr):
    """Find the memory mapping containing the given address."""
    for m in mappings:
        if m['start'] <= addr < m['end']:
            return m
    return None


def resolve_frames_via_maps(frames, pid, binary_path=None):
    """
    Resolve stack frame addresses using /proc/PID/maps and symbol tables.

    Returns:
        tuple of (resolved_names, app_frames) where:
        - resolved_names: list of strings, one per frame
        - app_frames: list of (index, func_name) for application frames
    """
    mappings = _parse_proc_maps(pid)
    if not mappings:
        logger.warning("Could not read memory maps for PID %d", pid)
        return None, []

    # Identify the main binary's basename for matching
    main_basename = os.path.basename(binary_path) if binary_path else None

    resolved_names = []
    app_frames = []  # (index, func_name) — only resolved application frames
    app_module_frames = []  # (index, module_path, offset) — ALL app frames incl. unresolved

    for i, (addr, bcc_sym) in enumerate(frames):
        mapping = _find_mapping_for_addr(mappings, addr)

        if not mapping or not mapping['path'] or mapping['path'].startswith('['):
            resolved_names.append("[unknown]")
            continue

        module_path = mapping['path']
        file_offset = addr - mapping['start'] + mapping['offset']

        # Try to resolve the symbol
        symbols = _load_symbols(module_path)
        func_name = _find_symbol(symbols, file_offset)

        # Determine if this is application code (not a standard library)
        module_basename = os.path.basename(module_path)
        is_app = not is_library_path(module_path)

        # Also consider the main binary and its modules as app code
        if main_basename and main_basename in module_basename:
            is_app = True
        # httpd modules, nginx modules, etc.
        if "/modules/" in module_path or "/mod_" in module_basename:
            is_app = True

        if func_name:
            resolved_names.append(func_name)
            if is_app:
                app_frames.append((i, func_name))
        else:
            label = f"[{module_basename}+0x{file_offset:x}]"
            resolved_names.append(label)
            if is_app:
                # Track unresolved app frames for callgraph inference
                app_module_frames.append((i, module_path, file_offset, label))

    resolved_count = sum(1 for n in resolved_names if not n.startswith("["))
    logger.info("Resolved %d/%d frames via /proc/maps + nm", resolved_count, len(frames))

    if app_frames:
        logger.info("Found %d resolved application frames", len(app_frames))
    if app_module_frames:
        logger.info(
            "Found %d unresolved application frames in modules: %s",
            len(app_module_frames),
            list(set(os.path.basename(m[1]) for m in app_module_frames))
        )

    return resolved_names, app_frames, app_module_frames


def _infer_boundary_from_callgraph(callgraph_functions, app_module_count,
                                    serve_syscall_name=None):
    """
    When the actual stack frames can't be resolved (stripped binary),
    use the callgraph topology to infer the most likely boundary function.

    For httpd:  main -> make_child -> child_main -> ...
    For nginx:  main -> ngx_master_process_cycle -> ngx_worker_process_cycle -> ...

    Strategy: find functions in the callgraph that:
    1. Are called by a small number of callers (entry-point-like)
    2. Have names suggesting a worker/child/serving role
    3. Are NOT "main" itself

    Args:
        callgraph_functions: set of function names, or dict of caller->callees
        app_module_count: number of unresolved app frames (indicates stack depth)
        serve_syscall_name: name of the syscall that triggered the stack trace

    Returns:
        (function_name, confidence) or (None, 0.0)
    """
    if not callgraph_functions:
        return None, 0.0

    # Common worker/serving entry point patterns across server applications
    worker_patterns = [
        r"child_main",
        r"worker_main",
        r"worker_process",
        r"ngx_worker_process_cycle",
        r"worker_libevent",
        r"server_main_loop",
        r"aeMain",
        r"event_loop",
        r"serve_loop",
        r"isc_app_ctxrun",
        r"listener_thread",
        r"worker_thread",
    ]

    # Search for matches in the callgraph
    candidates = []
    for func in callgraph_functions:
        for pattern in worker_patterns:
            if re.search(pattern, func, re.IGNORECASE):
                candidates.append(func)
                break

    if candidates:
        # Prefer the most specific match
        # Sort by: exact match first, then by name length (shorter = more likely entry point)
        candidates.sort(key=lambda x: len(x))
        best = candidates[0]
        logger.info(
            "Callgraph inference: found %d worker-pattern candidates: %s. "
            "Best match: '%s'",
            len(candidates), candidates, best
        )
        return best, 0.65

    return None, 0.0


def resolve_boundary_from_stack(frames, binary_path=None, callgraph_functions=None,
                                 pid=None, trigger_syscall=None):
    """
    Determine the phase boundary function from a captured stack trace.

    Resolution strategies (tried in order):
    1. /proc/PID/maps + nm symbol tables (works for non-stripped binaries)
    2. BCC symbol strings
    3. addr2line fallback
    4. Callgraph-based inference (for stripped modules)

    Args:
        frames: list of (addr, symbol_str) tuples from tracer.get_stack_trace()
        binary_path: optional path to the application binary
        callgraph_functions: optional set of function names from the static callgraph
        pid: process PID (needed for /proc/PID/maps resolution)
        trigger_syscall: name of the syscall that triggered the capture

    Returns:
        dict with boundary_function, serving_entry, full_stack, confidence
    """
    if not frames:
        logger.warning("Empty stack trace — cannot resolve boundary")
        return {
            "boundary_function": None,
            "serving_entry": None,
            "full_stack": [],
            "confidence": 0.0,
        }

    # --- Strategy 1: /proc/PID/maps + nm resolution ---
    app_module_frames = []
    if pid:
        result = resolve_frames_via_maps(frames, pid, binary_path)
        if result and result[0] is not None:
            resolved_names, app_frames, app_module_frames = result

            if app_frames:
                logger.info("Strategy 1 (maps+nm): found %d app frames", len(app_frames))
                return _pick_boundary(app_frames, resolved_names,
                                      callgraph_functions, confidence_base=0.8)

    # --- Strategy 2: BCC symbol strings ---
    resolved_names_bcc = []
    app_frames_bcc = []

    for i, (addr, sym) in enumerate(frames):
        name = extract_function_name(sym)
        resolved_names_bcc.append(name)
        if not is_library_frame(sym) and name != "[unknown]":
            app_frames_bcc.append((i, name))

    if app_frames_bcc:
        logger.info("Strategy 2 (BCC): found %d app frames", len(app_frames_bcc))
        return _pick_boundary(app_frames_bcc, resolved_names_bcc,
                              callgraph_functions, confidence_base=0.7)

    # --- Strategy 3: addr2line fallback ---
    if binary_path:
        logger.info("Trying addr2line fallback")
        app_frames_a2l = _addr2line_fallback(frames, binary_path)
        if app_frames_a2l:
            names = resolved_names if 'resolved_names' in dir() else resolved_names_bcc
            for idx, name in app_frames_a2l:
                if idx < len(names):
                    names[idx] = name
            return _pick_boundary(app_frames_a2l, names,
                                  callgraph_functions, confidence_base=0.6)

    # --- Strategy 4: Callgraph-based inference (for stripped modules) ---
    if app_module_frames and callgraph_functions:
        logger.info(
            "All app frames are in stripped modules. "
            "Attempting callgraph-based inference with %d unresolved app frames",
            len(app_module_frames)
        )
        inferred_name, confidence = _infer_boundary_from_callgraph(
            callgraph_functions,
            len(app_module_frames),
            serve_syscall_name=trigger_syscall,
        )

        if inferred_name:
            # Use the resolved_names we got (with module+offset labels)
            final_names = resolved_names if resolved_names else resolved_names_bcc
            return {
                "boundary_function": inferred_name,
                "serving_entry": inferred_name,
                "full_stack": final_names,
                "confidence": confidence,
                "resolution_method": "callgraph_inference",
                "note": (
                    f"Function inferred from callgraph patterns. "
                    f"The serving-phase stack has {len(app_module_frames)} frames "
                    f"in stripped application modules."
                ),
            }

    # --- Nothing worked ---
    final_names = resolved_names if 'resolved_names' in dir() and resolved_names else resolved_names_bcc
    logger.warning("Could not identify any application frames in stack")
    return {
        "boundary_function": None,
        "serving_entry": None,
        "full_stack": final_names,
        "confidence": 0.0,
    }


def _pick_boundary(app_frames, resolved_names, callgraph_functions,
                    confidence_base=0.7):
    """
    Given the list of application-level frames, pick the boundary function.
    """
    serving_entry_name = app_frames[0][1]

    if len(app_frames) >= 2:
        boundary_name = app_frames[1][1]
    else:
        boundary_name = serving_entry_name

    confidence = confidence_base
    if callgraph_functions:
        if boundary_name in callgraph_functions:
            confidence = max(confidence, 0.9)
            logger.info("Boundary function '%s' found in callgraph", boundary_name)
        elif serving_entry_name in callgraph_functions:
            logger.info(
                "Boundary '%s' not in callgraph, but serving entry '%s' is. "
                "Using serving entry instead.",
                boundary_name, serving_entry_name
            )
            boundary_name = serving_entry_name
            confidence = max(confidence, 0.8)
        else:
            for _, name in app_frames:
                if name in callgraph_functions:
                    logger.info("Found callgraph match '%s' deeper in stack", name)
                    boundary_name = name
                    confidence = max(confidence, 0.75)
                    break
            else:
                logger.warning(
                    "No application frame matches callgraph. "
                    "Best guess: '%s'", boundary_name
                )
                confidence = min(confidence, 0.5)

    return {
        "boundary_function": boundary_name,
        "serving_entry": serving_entry_name,
        "full_stack": resolved_names,
        "confidence": confidence,
    }


def _addr2line_fallback(frames, binary_path):
    """Fallback: use addr2line to resolve addresses."""
    app_frames = []
    if not os.path.isfile(binary_path):
        return app_frames

    addrs = [f"0x{addr:x}" for addr, _ in frames]
    try:
        result = subprocess.run(
            ["addr2line", "-f", "-e", binary_path] + addrs,
            capture_output=True, text=True, timeout=10
        )
        lines = result.stdout.strip().split("\n")
        for i in range(0, len(lines) - 1, 2):
            func_name = lines[i].strip()
            if func_name and func_name != "??" and func_name != "[unknown]":
                app_frames.append((i // 2, func_name))
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        logger.warning("addr2line fallback failed: %s", e)

    return app_frames


def load_callgraph_functions(callgraph_path, separator="->"):
    """
    Load function names from a callgraph file.

    Args:
        callgraph_path: path to the callgraph file
        separator: edge separator string

    Returns:
        set of function name strings
    """
    functions = set()
    if not os.path.isfile(callgraph_path):
        logger.warning("Callgraph file not found: %s", callgraph_path)
        return functions

    with open(callgraph_path, 'r') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and separator in line:
                parts = line.split(separator)
                if len(parts) == 2:
                    functions.add(parts[0].strip())
                    functions.add(parts[1].strip())

    logger.info("Loaded %d functions from callgraph %s", len(functions), callgraph_path)
    return functions
