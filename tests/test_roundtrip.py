"""Round-trip tests for CipherPick. Run with:  python -m pytest -q"""

import hashlib
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cipherpick as cp  # noqa: E402

PASSWORD = "correct horse battery staple"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture()
def photos(tmp_path):
    """A small photo folder with nested folders, odd names and a few big files."""
    root = tmp_path / "photos"
    (root / "trip" / "day 1").mkdir(parents=True)
    (root / "நினைவுகள்").mkdir()
    files = {
        "a.avif": 300_000,
        "b.JPG": 1,
        "empty.png": 0,
        "trip/big.avif": cp.CHUNK * 3 + 123,
        "trip/exact.webp": cp.CHUNK * 2,          # exact multiple of the chunk size
        "trip/day 1/shot.heic": 2_500_000,
        "நினைவுகள்/படம்.jpeg": 700_000,
        "notes.txt": 50,                          # not an image, packed in the default mode
    }
    for name, size in files.items():
        (root / name).write_bytes(os.urandom(size))
    return root


def images_only(root: Path):
    return {p.relative_to(root).as_posix(): sha(p) for p in cp.find_images(root)}


def everything(root: Path):
    return {p.relative_to(root).as_posix(): sha(p) for p in cp.find_files(root)}


def restored(out: Path):
    return {p.relative_to(out).as_posix(): sha(p) for p in out.rglob("*") if p.is_file()}


def test_single_file_roundtrip(photos, tmp_path):
    before = everything(photos)
    result = cp.pack_folder(photos, PASSWORD, show_progress=False)
    assert [p.name for p in result.outputs] == ["model.pkl"]
    assert result.files == len(before) == 8
    assert "notes.txt" in before

    out = tmp_path / "restored"
    count = cp.unpack_parts(cp.find_parts(result.outputs[0]), out, PASSWORD, show_progress=False)
    assert count == 8
    assert restored(out) == before


def test_split_roundtrip(photos, tmp_path):
    before = everything(photos)
    result = cp.pack_folder(photos, PASSWORD, split_bytes=2 * 1024 * 1024, show_progress=False)
    assert len(result.outputs) > 1
    assert result.outputs[0].name.startswith("model-00001-of-")

    # Finding the set from any single part, or from the folder, gives the same list.
    from_part = cp.find_parts(result.outputs[2])
    from_folder = cp.find_parts(photos)
    assert from_part == from_folder == result.outputs

    out = tmp_path / "restored"
    cp.unpack_parts(from_part, out, PASSWORD, show_progress=False)
    assert restored(out) == before


def test_wrong_password(photos, tmp_path):
    result = cp.pack_folder(photos, PASSWORD, show_progress=False)
    with pytest.raises(cp.WrongPassword):
        cp.unpack_parts(result.outputs, tmp_path / "nope", "not the password", show_progress=False)
    assert not (tmp_path / "nope").exists()


def test_tampering_is_detected(photos, tmp_path):
    result = cp.pack_folder(photos, PASSWORD, show_progress=False)
    blob = bytearray(result.outputs[0].read_bytes())
    blob[len(blob) // 2] ^= 0x01
    result.outputs[0].write_bytes(bytes(blob))
    with pytest.raises(cp.CipherPickError):
        cp.unpack_parts(result.outputs, tmp_path / "bad", PASSWORD, show_progress=False)


def test_truncation_is_detected(photos, tmp_path):
    result = cp.pack_folder(photos, PASSWORD, show_progress=False)
    data = result.outputs[0].read_bytes()
    result.outputs[0].write_bytes(data[: len(data) - (cp.CHUNK + cp.TAG)])
    with pytest.raises(cp.CipherPickError):
        cp.unpack_parts(result.outputs, tmp_path / "cut", PASSWORD, show_progress=False)


def test_missing_part_is_reported(photos):
    result = cp.pack_folder(photos, PASSWORD, split_bytes=2 * 1024 * 1024, show_progress=False)
    result.outputs[1].unlink()
    with pytest.raises(cp.CipherPickError, match="missing"):
        cp.find_parts(result.outputs[0])


def test_output_looks_like_random_bytes(photos):
    result = cp.pack_folder(photos, PASSWORD, show_progress=False)
    head = result.outputs[0].read_bytes()[:64]
    assert len(set(head)) > 40          # no readable header, no magic number


def test_originals_untouched_and_rerun_replaces_output(photos):
    before = everything(photos)
    cp.pack_folder(photos, PASSWORD, show_progress=False)
    cp.pack_folder(photos, PASSWORD, split_bytes=2 * 1024 * 1024, show_progress=False)
    names = sorted(p.name for p in cp.existing_outputs(photos))
    assert "model.pkl" not in names     # the old single file was replaced by parts
    assert everything(photos) == before     # packed files are never counted as originals
    assert not list(photos.glob(cp.TMP_PREFIX + "*"))


def test_images_only_mode(photos, tmp_path):
    before = images_only(photos)
    result = cp.pack_folder(photos, PASSWORD, show_progress=False, images_only=True)
    assert result.files == len(before) == 7
    out = tmp_path / "restored"
    cp.unpack_parts(result.outputs, out, PASSWORD, show_progress=False)
    assert restored(out) == before
    assert not (out / "notes.txt").exists()


def test_any_kind_of_file_roundtrip(tmp_path):
    root = tmp_path / "stuff"
    (root / "docs" / "deep" / "er").mkdir(parents=True)
    files = {
        "report.pdf": 120_000,
        "movie.mp4": cp.CHUNK * 4 + 7,
        "archive.zip": 333_333,
        "setup.exe": 900_000,
        "data.sqlite": 65_536,
        "script.py": 400,
        "README": 90,                      # no extension
        ".env": 30,                        # hidden file
        "Makefile": 12,
        "weird.name.with.dots.tar.gz": 5_000,
        "docs/deep/er/sheet.xlsx": 70_000,
        "docs/résumé (final) #2.docx": 20_000,
        "zero.bin": 0,
    }
    for name, size in files.items():
        (root / name).write_bytes(os.urandom(size))
    before = everything(root)
    assert len(before) == len(files)

    result = cp.pack_folder(root, PASSWORD, split_bytes=2 * 1024 * 1024, show_progress=False)
    assert result.files == len(files)
    out = tmp_path / "restored"
    cp.unpack_parts(cp.find_parts(root), out, PASSWORD, show_progress=False)
    assert restored(out) == before


def test_own_output_is_never_packed(tmp_path):
    root = tmp_path / "f"
    root.mkdir()
    (root / "a.txt").write_bytes(b"hello")
    first = cp.pack_folder(root, PASSWORD, show_progress=False)
    (root / ".cipherpick-tmp-00001").write_bytes(b"leftover")
    second = cp.pack_folder(root, PASSWORD, show_progress=False)
    assert first.files == second.files == 1
    out = tmp_path / "restored"
    cp.unpack_parts(second.outputs, out, PASSWORD, show_progress=False)
    assert sorted(restored(out)) == ["a.txt"]


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks not available")
def test_broken_link_is_skipped_not_fatal(tmp_path):
    root = tmp_path / "f"
    root.mkdir()
    (root / "ok.bin").write_bytes(b"data")
    try:
        os.symlink(root / "missing-target", root / "dangling")
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symlinks here")
    result = cp.pack_folder(root, PASSWORD, show_progress=False)
    assert result.files == 1 and len(result.skipped) == 1


def test_empty_folder_and_empty_password(tmp_path):
    with pytest.raises(cp.CipherPickError):
        cp.pack_folder(tmp_path, PASSWORD, show_progress=False)
    (tmp_path / "x.png").write_bytes(b"1")
    with pytest.raises(cp.CipherPickError):
        cp.pack_folder(tmp_path, "", show_progress=False)


def test_path_escape_is_blocked(tmp_path):
    with pytest.raises(cp.CipherPickError):
        cp.safe_join(tmp_path.resolve(), "../evil.png")
