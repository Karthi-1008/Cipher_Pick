<p align="center">
  <img src="assets/banner.svg" alt="CipherPick: lock a folder of files into one password-protected file" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Karthi-1008/CipherPick/actions/workflows/tests.yml"><img src="https://github.com/Karthi-1008/CipherPick/actions/workflows/tests.yml/badge.svg" alt="tests"></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-2FA698?labelColor=0E2A2F" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/encryption-AES--256--GCM-E0B04A?labelColor=0E2A2F" alt="AES-256-GCM">
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-2FA698?labelColor=0E2A2F" alt="Platforms">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-E0B04A?labelColor=0E2A2F" alt="MIT license"></a>
</p>

# CipherPick

CipherPick turns a whole folder of **any kind of file** (photos, videos, documents, archives, anything) into **one password-protected file**, and turns that file back into the **exact same files** whenever you want them. One Python script, one password, nothing to configure.

**Website:** <https://karthi-1008.github.io/CipherPick/>

<p align="center">
  <img src="assets/terminal-demo.svg" alt="CipherPick packing a folder in the terminal, with a live progress bar" width="780">
</p>

## Contents

- [Features](#features)
- [Quick start](#quick-start)
- [Use it from Python](#use-it-from-python)
- [How it works](#how-it-works)
- [Good to know](#good-to-know)
- [Security notes](#security-notes)
- [Troubleshooting](#troubleshooting)
- [Run the tests](#run-the-tests)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

## Features

- **Any file type.** Everything under the folder is packed by default, including hidden files and files with no extension. Choose **images only** if you want just pictures.
- **Nothing is lost.** Files are never decoded, resized or recompressed. Unpacking gives back the same bytes, names and folders.
- **One password, real encryption.** AES-256-GCM with a key derived from your password using scrypt. Edited, truncated or damaged files are detected instead of silently restored wrong.
- **Easy on memory.** Files are streamed in 1 MB pieces, so large folders and big videos don't need much RAM.
- **Split if you want.** Type a size in MB and the output becomes numbered parts. Unpacking finds and joins them.
- **A progress bar that moves.** Speed and time left are shown while it works.
- **Your originals stay put.** CipherPick only reads your files. It never modifies or deletes them.
- **No labels in the file.** There is no header or magic number, and file names are encrypted too.
- **One file to carry.** The tool is `cipherpick.py`. Its only dependency is the `cryptography` package.

## Quick start

You need Python 3.9 or newer. On Windows, install it from [python.org](https://www.python.org/downloads/) and tick **Add python.exe to PATH**.

```bash
git clone https://github.com/Karthi-1008/CipherPick.git
cd CipherPick
pip install -r requirements.txt
python cipherpick.py
```

No git? Click **Code > Download ZIP**, unzip it, and open a terminal in that folder. CipherPick then asks one question at a time.

### Pack a folder

```text
  Choose 1 or 2: 1
  Paste the folder that has your files:
  > D:\Photos\Holiday

  What should be packed?
  [1] Everything: any kind of file (default)
  [2] Images only
  >

  Found 412 files, 1.8 GB in total (subfolders included).

  Split into parts? Type a size in MB (for example 50 or 100),
  or press Enter for one single file: 100

  Choose a password (typing is hidden):
  Type it again to confirm:

  Done! Your files are locked.
```

The packed file is saved **next to your files** as `model.pkl`, or `model-00001-of-00019.pkl`, `model-00002-of-00019.pkl`, and so on if you chose a split size. Packing again replaces the earlier packed file, and never packs it into itself.

> **Windows tip:** in File Explorer, hold **Shift**, right-click a folder and choose **Copy as path**. Paste it straight in. Quote marks are ignored.

### Unpack

Run `python cipherpick.py` again, choose **2**, paste the packed file (any part works) or the folder holding it, and type your password. Files appear in a `restored_files` folder next to the packed file, or wherever you point it. A wrong password lets you retry (three attempts), and nothing is written until the password is right.

## Use it from Python

The same engine can be called from your own code:

```python
import cipherpick as cp

# Pack every file under ./vault into ./vault/model.pkl
result = cp.pack_folder("vault", "a long passphrase", show_progress=False)
print(result.files, [p.name for p in result.outputs])

# Restore from the packed file (any part of a split set works)
cp.unpack_parts(cp.find_parts(result.outputs[0]), "restored", "a long passphrase", show_progress=False)
```

`pack_folder` also accepts `split_bytes=` for numbered parts and `images_only=True` to pack only images.

## How it works

<p align="center">
  <img src="assets/how-it-works.svg" alt="Folder of files, packed into model.pkl, unpacked into the same files" width="100%">
</p>

1. **Pack.** CipherPick walks your folder (subfolders included) and writes each file's relative path, size and raw bytes into one stream.
2. **Encrypt.** Your password is stretched into a 256-bit key with scrypt, and the stream is encrypted with AES-256-GCM in 1 MB blocks.
3. **Split (optional).** If you chose a part size, the output is cut into numbered files of about that size.
4. **Unpack.** The same steps run in reverse. Every block is verified before use, and every file is written back with its original name and folder.

The byte-level layout is in [docs/FORMAT.md](docs/FORMAT.md).

## Good to know

| Question | Answer |
| --- | --- |
| Which files are packed? | All regular files under the folder and its subfolders. With **images only**: AVIF, JPEG, PNG, GIF, WebP, BMP, TIFF, HEIC/HEIF, SVG, ICO, JPEG 2000/XL and common camera RAW formats. |
| What is left out? | CipherPick's own packed files, and non-regular files such as pipes and sockets. Unreadable files and broken links are skipped and listed. Empty folders are not stored, only the files inside folders. |
| Will the output be smaller? | No. Nothing is compressed, so files are stored as they are. The overhead is a few bytes per megabyte. |
| Can I rename the packed file? | A single `model.pkl` can be renamed. For split sets, keep the generated names and keep every part in one folder. |
| Do packed files from 1.0 still open? | Yes. The file format did not change in 1.1. |

## Security notes

**What protects your files**

- AES-256-GCM encryption with a fresh random salt per part.
- scrypt key derivation (N = 2^15, r = 8, p = 1), so every password guess costs time and memory.
- Authenticated encryption: if anyone edits, truncates or swaps parts of a file, unpacking fails with an error.
- File and folder names are encrypted with the contents.
- All cryptography comes from the `cryptography` library.

**What to keep in mind**

> [!WARNING]
> Your password is the whole lock. There is no reset and no recovery. If it is lost, the files are gone.

- The `.pkl` name and missing header are camouflage, not protection. The encryption is what keeps people out.
- It is not a real pickle, and CipherPick never unpickles anything, so a packed file can't run code on your computer.
- Someone holding the file can see roughly how much data it holds.
- Keep a backup of the packed file. A damaged or deleted file can't be rebuilt.
- This project has not had an independent security audit.

## Troubleshooting

<details>
<summary><strong>"CipherPick needs one small package"</strong></summary>

Run `pip install cryptography` (or `pip install -r requirements.txt`) and start it again.
</details>

<details>
<summary><strong>"Wrong password, or this is not a CipherPick file"</strong></summary>

Check the password for typos and caps lock. The same message appears if the file isn't a CipherPick file, or if you pointed at a part from a different set.
</details>

<details>
<summary><strong>"Some parts are missing"</strong></summary>

Put every `model-0000N-of-0000M.pkl` part in one folder, with their generated names unchanged.
</details>

<details>
<summary><strong>"More than one packed file in that folder"</strong></summary>

Paste the exact packed file instead of the folder.
</details>

## Run the tests

```bash
pip install pytest
python -m pytest -q
```

The suite packs and unpacks folders of mixed file types (video, PDF, ZIP, hidden and extension-less files) with nested and non-English names, empty files, exact-multiple sizes and split sets. It also checks that wrong passwords, tampering, truncation and missing parts are all caught. CI runs it on Windows and Linux for Python 3.9, 3.11 and 3.13.

## Roadmap

- [x] **v1.0.** Images: pack, unpack, password, split parts, progress bar
- [x] **v1.1.** Any kind of file, with an images-only option
- [ ] Command-line options for scripting (`--pack`, `--unpack`, `--password-file`)
- [ ] A simple window with buttons, for people who don't like terminals

## Contributing

Ideas and bug reports are welcome. Open an [issue](https://github.com/Karthi-1008/CipherPick/issues), or send a pull request with a test that shows what changed.

```text
CipherPick/
├── cipherpick.py        the whole tool, one file
├── requirements.txt     just "cryptography"
├── docs/FORMAT.md       the byte-level file format
├── site/                the GitHub Pages website
├── tests/               round-trip and tamper tests
├── assets/              logo, banner, diagrams
└── .github/workflows/   tests, and the Pages deploy
```

## License

[MIT](LICENSE). Use it, change it, share it.

<p align="center">
  <img src="assets/logo.svg" alt="" width="64"><br>
  Made by <a href="https://github.com/Karthi-1008">A. Karthikeyan</a>
</p>
