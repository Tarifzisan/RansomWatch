import os

import monitor


def test_header_check(tmp_path):
    good = tmp_path / "good.jpg"
    good.write_bytes(b"\xff\xd8\xff" + b"data")
    bad = tmp_path / "bad.jpg"
    bad.write_bytes(b"not an image")
    assert not monitor.bad_header(good)
    assert monitor.bad_header(bad)


def test_entropy(tmp_path):
    plain = tmp_path / "plain.txt"
    plain.write_bytes(b"a" * 4096)
    noise = tmp_path / "noise.txt"
    noise.write_bytes(os.urandom(4096))
    assert monitor.entropy(plain) < 1
    assert monitor.entropy(noise) > 7.2


def test_canary_raises_alert(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    canary = tmp_path / monitor.CANARY
    canary.write_text("changed")
    monitor.Detector().record("modified", str(canary))
    assert (tmp_path / "alerts.csv").exists()


def test_normal_edit_is_quiet(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    note = tmp_path / "notes.txt"
    note.write_text("hello")
    monitor.Detector().record("modified", str(note))
    assert not (tmp_path / "alerts.csv").exists()
