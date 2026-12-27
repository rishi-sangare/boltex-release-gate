from gate import seal


def _keys(tmp_path, monkeypatch):
    monkeypatch.setattr(seal, "KEY_PATH", tmp_path / "k")
    monkeypatch.setattr(seal, "PUB_PATH", tmp_path / "p")
    seal.keygen()


def test_roundtrip(tmp_path, monkeypatch):
    _keys(tmp_path, monkeypatch)
    src = tmp_path / "src" / "results" / "1.0.12"
    src.mkdir(parents=True)
    (src / "matrix.json").write_text("details")
    assert seal.seal_dir(tmp_path / "src", tmp_path / "sealed") == 1
    files = list((tmp_path / "sealed").rglob("*"))
    assert [f.name for f in files] == [seal.BLOB]
    blob = files[0].read_bytes()
    assert b"details" not in blob and b"matrix" not in blob
    assert seal.unseal_dir(tmp_path / "sealed", tmp_path / "out") == 1
    assert (tmp_path / "out/results/1.0.12/matrix.json").read_text() == "details"


def test_empty_and_full_look_alike(tmp_path, monkeypatch):
    _keys(tmp_path, monkeypatch)
    assert seal.seal_dir(tmp_path / "missing", tmp_path / "a") == 0
    src = tmp_path / "src"
    src.mkdir()
    (src / "x.json").write_text("y" * 5000)
    seal.seal_dir(src, tmp_path / "b")
    a, b = (tmp_path / "a" / seal.BLOB).stat().st_size, (tmp_path / "b" / seal.BLOB).stat().st_size
    assert a == b
    assert seal.unseal_dir(tmp_path / "a", tmp_path / "out") == 0
