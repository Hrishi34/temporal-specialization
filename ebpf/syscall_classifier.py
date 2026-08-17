"""
Syscall Classifier for Phase Detection

Classifies syscalls into initialization-phase and serving-phase categories.
Uses manually curated signatures based on common server application patterns.
Provides a scoring function for sliding-window phase detection.
"""

import os
import sys
import logging

# Syscalls characteristic of the INITIALIZATION phase.
# These are typically called during startup, config parsing, socket setup,
# privilege dropping, and process forking — but NOT during steady-state serving.
INIT_SYSCALLS = {
    # Process management (forking workers, setting up daemons)
    "fork", "vfork", "clone", "clone3", "execve", "execveat",
    # Privilege / credential management
    "setuid", "setgid", "setreuid", "setregid",
    "setresuid", "setresgid", "setgroups",
    "prctl",        # often used for dropping capabilities
    "capset",
    # Filesystem setup (chroot jails, config loading)
    "chroot", "chdir", "fchdir", "pivot_root",
    "mount", "umount2",
    # Socket setup (initial binding)
    "bind", "listen",
    # Module / library loading
    "init_module", "finit_module",
    # Signal setup
    "rt_sigaction", "sigaltstack",
    # Memory mapping (loading shared libraries, JIT)
    "mprotect",     # used heavily during library loading
    # Security policies
    "seccomp",
    "unshare",
}

# Syscalls characteristic of the SERVING phase.
# These dominate during steady-state request handling in server applications.
SERVE_SYSCALLS = {
    # Connection handling
    "accept", "accept4",
    # I/O multiplexing (event loops)
    "epoll_wait", "epoll_pwait", "epoll_pwait2",
    "poll", "ppoll",
    "select", "pselect6",
    # Data transfer
    "read", "readv", "pread64", "preadv",
    "write", "writev", "pwrite64", "pwritev",
    "sendto", "recvfrom",
    "sendmsg", "recvmsg",
    "sendfile",
    # Timer operations (common in event loops)
    "timerfd_settime", "timer_settime",
    # File descriptor management (per-request)
    "close",
}

# Syscalls that appear in BOTH phases and are not useful for classification.
NEUTRAL_SYSCALLS = {
    "brk", "mmap", "munmap", "mremap",
    "futex", "nanosleep", "clock_nanosleep",
    "gettimeofday", "clock_gettime",
    "getpid", "getuid", "geteuid", "getgid", "getegid",
    "ioctl", "fcntl",
    "openat", "open", "stat", "fstat", "lstat", "newfstatat",
    "lseek",
    "socket",  # created during init AND sometimes per-connection
    "setsockopt", "getsockopt",
    "pipe", "pipe2",
    "dup", "dup2", "dup3",
    "epoll_create", "epoll_create1", "epoll_ctl",  # setup, not per-request
}


def score_window(syscall_counts):
    """
    Score a window of syscall counts to determine phase.

    Args:
        syscall_counts: dict mapping syscall_name (str) -> count (int)

    Returns:
        float: Score from -1.0 (purely init) to +1.0 (purely serving).
               Values near 0 indicate mixed or ambiguous phase.
    """
    init_count = 0
    serve_count = 0

    for name, count in syscall_counts.items():
        if name in INIT_SYSCALLS:
            init_count += count
        elif name in SERVE_SYSCALLS:
            serve_count += count
        # NEUTRAL_SYSCALLS and unknown syscalls are ignored

    total = init_count + serve_count
    if total == 0:
        return 0.0

    return (serve_count - init_count) / total


def classify_syscall(name):
    """
    Classify a single syscall by name.

    Args:
        name: syscall name string (e.g., "accept", "bind")

    Returns:
        str: "init", "serve", "neutral", or "unknown"
    """
    if name in INIT_SYSCALLS:
        return "init"
    elif name in SERVE_SYSCALLS:
        return "serve"
    elif name in NEUTRAL_SYSCALLS:
        return "neutral"
    else:
        return "unknown"


def get_serve_trigger_syscalls():
    """
    Return syscall names that strongly indicate the serving phase has begun.
    These are used to trigger stack trace capture.
    The first call to accept/epoll_wait after init is a strong signal.
    """
    return {
        "accept", "accept4",
        "epoll_wait", "epoll_pwait",
        "poll", "ppoll",
        "select", "pselect6"
    }


def summarize_window(syscall_counts):
    """
    Produce a human-readable summary of a syscall window for debugging.

    Args:
        syscall_counts: dict mapping syscall_name -> count

    Returns:
        dict with init_count, serve_count, neutral_count, score
    """
    init_count = sum(c for n, c in syscall_counts.items() if n in INIT_SYSCALLS)
    serve_count = sum(c for n, c in syscall_counts.items() if n in SERVE_SYSCALLS)
    neutral_count = sum(c for n, c in syscall_counts.items() if n in NEUTRAL_SYSCALLS)
    unknown_count = sum(c for n, c in syscall_counts.items()
                        if n not in INIT_SYSCALLS
                        and n not in SERVE_SYSCALLS
                        and n not in NEUTRAL_SYSCALLS)

    return {
        "init_count": init_count,
        "serve_count": serve_count,
        "neutral_count": neutral_count,
        "unknown_count": unknown_count,
        "score": score_window(syscall_counts),
        "init_syscalls": {n: c for n, c in syscall_counts.items() if n in INIT_SYSCALLS},
        "serve_syscalls": {n: c for n, c in syscall_counts.items() if n in SERVE_SYSCALLS},
    }
