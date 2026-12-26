"""Safe test: only changes dummy files that this run creates."""
import os, sys, time, uuid
from pathlib import Path

folder = Path("test_folder") / f"sim_{uuid.uuid4().hex[:8]}"
folder.mkdir(parents=True)
JPG = "jpg" in sys.argv[1:]     # encrypt in place, no rename
ext, head = (".jpg", b"\xff\xd8\xff") if JPG else (".txt", b"")
files = [folder / f"doc_{i}{ext}" for i in range(20)]
for f in files:
    f.write_bytes(head + b"hello world\n" * 200)
time.sleep(12)   # let the creation events leave the window

for f in files:
    f.write_bytes(os.urandom(4096))     # random bytes look like encrypted data
    if not JPG:
        f.rename(f.with_suffix(".locked"))
    time.sleep(12 if "slow" in sys.argv[1:] else 0.2)
print("Simulation done:", folder)
