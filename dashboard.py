import csv
from collections import deque
from flask import Flask, render_template_string

app = Flask(__name__)

PAGE = """<!doctype html>
<meta charset="utf-8"><meta http-equiv="refresh" content="3">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RansomWatch</title>
<style>
 body{font-family:sans-serif;max-width:900px;margin:auto;padding:16px}
 .box{padding:14px;border-radius:8px;color:#fff;background:{{ '#b3261e' if alerts else '#1e6b3a' }}}
 table{width:100%;border-collapse:collapse;margin-bottom:24px;font-size:14px}
 td,th{border-bottom:1px solid #ccc;padding:6px;text-align:left;word-break:break-all}
</style>
<h1>RansomWatch</h1>
<div class="box">{{ 'Alert recorded: check below' if alerts else 'No alerts recorded' }}</div>
<h2>Alerts</h2>
<table><tr><th>Time</th><th>Score</th><th>Files</th></tr>
{% for r in alerts %}<tr>{% for c in r %}<td>{{ c }}</td>{% endfor %}</tr>{% endfor %}</table>
<h2>Recent file activity</h2>
<table><tr><th>Time</th><th>Event</th><th>File</th><th>Flags</th></tr>
{% for r in events %}<tr>{% for c in r %}<td>{{ c }}</td>{% endfor %}</tr>{% endfor %}</table>
"""

def latest(path, n):
    try:
        with open(path, newline="", encoding="utf-8") as f:
            return list(deque(csv.reader(f), n))[::-1]
    except FileNotFoundError:
        return []

@app.route("/")
def home():
    return render_template_string(PAGE, alerts=latest("alerts.csv", 10),
                                  events=latest("timeline.csv", 50))

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
