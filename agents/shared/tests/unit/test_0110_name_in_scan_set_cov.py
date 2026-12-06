"""0110: `read_bytes_safe` reads raw bytes under a size cap, through the read recorder."""

from __future__ import annotations

from shared.tools.file_scanner import read_bytes_safe, record_reads


def test_read_bytes_safe_reads_caps_and_records(tmp_path) -> None:
    small, big, missing = tmp_path / "k.der", tmp_path / "big.bin", tmp_path / "nope"
    small.write_bytes(b"\x30\x00")
    big.write_bytes(b"x" * 11)
    with record_reads() as reads:
        assert read_bytes_safe(small, max_size=10) == b"\x30\x00"
        assert read_bytes_safe(big, max_size=10) is None
        assert read_bytes_safe(missing) is None
    assert reads == {str(small)}


def test_minified_probe_is_not_a_recorded_read(tmp_path) -> None:
    from shared.tools.file_scanner import clear_caches, is_minified_content, record_reads

    bundle = tmp_path / "app.js"
    bundle.write_text("var a=1;" * 2000)
    clear_caches()
    with record_reads() as reads:
        assert is_minified_content(bundle)
    assert reads == set()
