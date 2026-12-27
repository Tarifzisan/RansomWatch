"""Guess which process is writing the most. A heuristic, not proof."""
import csv
import os
import threading
import time

import psutil

last = {}   # pid -> write operations at the previous sample


def sample():
    """Return [(new_writes, process)] since the previous call, busiest first."""
    now, result = {}, []
    for p in psutil.process_iter():
        if p.pid == os.getpid():
            continue
        try:
            count = p.io_counters().write_count
        except (psutil.Error, AttributeError):
            continue
        now[p.pid] = count
        if p.pid in last and count > last[p.pid]:
            result.append((count - last[p.pid], p))
    last.clear()
    last.update(now)
    return sorted(result, key=lambda r: r[0], reverse=True)


def start():
    def loop():
        while True:
            with lock:
                recent[:] = sample()
            time.sleep(1)
    threading.Thread(target=loop, daemon=True).start()


def report(n=3):
    with lock:
        found = sample() or recent
        for writes, p in found[:n]:
            try:
                name, cmd = p.name(), " ".join(p.cmdline())[:120]
            except psutil.Error:
                name, cmd = "?", "(ended or access denied)"
            print(f"  suspect: PID {p.pid} {name} writes={writes} | {cmd}", flush=True)
            with open("suspects.csv", "a", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow([time.strftime("%F %T"), p.pid, name, writes])


lock = threading.Lock()
recent = []
