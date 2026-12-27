import csv, math, sys, time
from collections import Counter, deque
from pathlib import Path
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

import suspects

WINDOW = 10        # seconds
THRESHOLD = 60     # alert score
SLOW_WINDOW = 300  # seconds, to catch slow attacks
SLOW_LIMIT = 5     # damaged files within SLOW_WINDOW
BAD_EXT = {".locked", ".encrypted", ".enc", ".crypt"}
PACKED = {".zip", ".jpg", ".jpeg", ".png", ".mp4", ".pdf", ".docx", ".xlsx", ".pptx", ".7z",
          ".gz", ".rar", ".mp3", ".webp"}
CANARY = "!000_canary.txt"
# file types whose first bytes we can verify
CHECKED = {".jpg", ".jpeg", ".png", ".pdf", ".zip", ".docx", ".xlsx", ".pptx", ".7z", ".mp4"}
MAGIC = (b"\xff\xd8\xff", b"\x89PNG", b"PK", b"7z\xbc\xaf\x27\x1c")

def bad_header(p):
    if p.suffix.lower() not in CHECKED or p.name.startswith("~$"):
        return False
    try:
        with open(p, "rb") as f:
            head = f.read(1024)
    except OSError:
        return False
    if not head:
        return False
    # any known signature is fine, so a PNG named .jpg is not flagged
    return not (head.startswith(MAGIC) or b"%PDF" in head or head[4:8] == b"ftyp")

def entropy(path):
    try:
        data = Path(path).read_bytes()[:65536]
    except OSError:
        return 0.0
    n = len(data)
    return -sum(c/n * math.log2(c/n) for c in Counter(data).values()) if n else 0.0

class Detector(FileSystemEventHandler):
    def __init__(self):
        self.events = deque()   # (time, kind, path)
        self.last_alert = 0
        self.damaged = {}       # path -> time it was last seen damaged

    def record(self, kind, path, old=None):
        now = time.time()
        p = Path(path)
        flags = []
        if CANARY in (p.name, Path(old or path).name):
            flags.append("canary")
        if kind == "renamed" and p.suffix.lower() in BAD_EXT:
            flags.append("bad_ext")
        if kind in ("modified", "renamed") and p.suffix.lower() not in PACKED and entropy(p) > 7.2:
            flags.append("entropy")
        if kind in ("modified", "renamed") and bad_header(p):
            flags.append("bad_header")
        if old:     # count a renamed file once, not as two files
            self.events = deque((t, k, str(p) if f == str(Path(old)) else f, fl)
                                for t, k, f, fl in self.events)
        self.events.append((now, kind, str(p), flags))
        while self.events and now - self.events[0][0] > WINDOW:
            self.events.popleft()
        with open("timeline.csv", "a", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow([time.strftime("%F %T"), kind, str(p), "|".join(flags)])
        if old:
            self.damaged.pop(str(Path(old)), None)
        if {"entropy", "bad_header"} & set(flags):
            self.damaged[str(p)] = now
        self.damaged = {f: t for f, t in self.damaged.items() if now - t <= SLOW_WINDOW}
        self.check(now)

    def check(self, now):
        def files(flag):
            return len({e[2] for e in self.events if flag in e[3]})
        touched = len({e[2] for e in self.events})
        score = (min(touched, 20)            # mass activity: max 20
                 + min(files("bad_ext") * 6, 30)
                 + min(len({e[2] for e in self.events
                            if {"entropy", "bad_header"} & set(e[3])}) * 12, 60)
                 + (60 if files("canary") else 0))
        slow = len(self.damaged) >= SLOW_LIMIT
        if slow and score < THRESHOLD:
            score, touched = THRESHOLD, len(self.damaged)
        if score >= THRESHOLD and now - self.last_alert > WINDOW:
            self.damaged.clear()
            self.last_alert = now
            with open("alerts.csv", "a", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow([time.strftime("%F %T"), min(score, 100), touched])
            print(f"\n[ALERT] score={min(score, 100)}, {touched} files\n", flush=True)
            suspects.report()

    def on_modified(self, e):
        if not e.is_directory: self.record("modified", e.src_path)
    def on_created(self, e):
        if not e.is_directory: self.record("created", e.src_path)
    def on_deleted(self, e):
        if not e.is_directory: self.record("deleted", e.src_path)
    def on_moved(self, e):
        if not e.is_directory: self.record("renamed", e.dest_path, e.src_path)

if __name__ == "__main__":
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else "test_folder")
    folder.mkdir(exist_ok=True)
    canary = folder / CANARY
    if not canary.exists():
        canary.write_text("Do not edit. RansomWatch canary file.\n")
    obs = Observer()
    obs.schedule(Detector(), str(folder), recursive=True)
    obs.start()
    suspects.start()
    print(f"Watching {folder.resolve()} (Ctrl+C to stop)", flush=True)
    try:
        while True: time.sleep(1)
    except KeyboardInterrupt:
        obs.stop()
    obs.join()
