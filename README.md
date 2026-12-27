# RansomWatch

A small ransomware early warning prototype. It watches a folder, scores suspicious file activity and shows alerts on a local web dashboard.

## Features
- Lists suspect processes on alert (heuristic, based on write counts)
- Real-time file monitoring (Watchdog)
- Mass change, suspicious extension, entropy and file header checks
- Canary (decoy) file
- Slow attack detection (5 damaged files within 5 minutes)
- Flask dashboard with alerts and activity timeline

## Run
    pip install -r requirements.txt
    python monitor.py       # terminal 1
    python dashboard.py     # terminal 2, then open http://127.0.0.1:5000
    python simulator.py     # terminal 3 (options: jpg, slow)

The simulator only changes dummy files that it creates inside `test_folder`.

## Limitations
This is a learning project, not a replacement for antivirus or backups. It cannot stop processes, and its suspect list is only a guess (in one test a browser ranked alongside the simulator).
