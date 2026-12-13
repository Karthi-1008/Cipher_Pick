<p align="center">
  <img src="assets/banner.svg" alt="CipherPick: lock a folder of images into one password-protected file" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Karthi-1008/CipherPick/actions/workflows/tests.yml"><img src="https://github.com/Karthi-1008/CipherPick/actions/workflows/tests.yml/badge.svg" alt="tests"></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-2FA698?labelColor=0E2A2F" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/encryption-AES--256--GCM-E0B04A?labelColor=0E2A2F" alt="AES-256-GCM">
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-2FA698?labelColor=0E2A2F" alt="Platforms">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-E0B04A?labelColor=0E2A2F" alt="MIT license"></a>
</p>

CipherPick turns a whole folder of images into **one password-protected file**, and turns that file back into the **exact same images** whenever you want them. One script, one password, nothing to configure.

It was built for a very ordinary problem: you have hundreds of photos (AVIF, JPEG, PNG, anything), you want them tucked away in a single file that nobody can open without your password, and you want every picture to come back untouched.

<p align="center">
  <img src="assets/terminal-demo.svg" alt="CipherPick packing a folder in the terminal, with a live progress bar" width="780">
</p>

## Why you might like it

- **Nothing is lost.** Images are never decoded, resized or recompressed. Unpacking gives you the same bytes you started with, with the same names and the same folders.
- **One password, real encryption.** AES-256-GCM, with the key derived from your password using scrypt. Edited or damaged files are detected instead of silently restored wrong.
- **Easy on your computer.** Files are streamed in 1 MB pieces, so even a 100 GB folder needs only a small amount of memory. On a 1.2 GB test it peaked at about 60 MB of RAM.
- **Split if you want.** Type `100` and your output becomes 100 MB parts, handy for uploads and for older storage. Unpacking finds and joins them for you.
- **A progress bar that moves.** Speed and time left are shown while it works, so you always know it hasn't frozen.
- **Your originals stay put.** CipherPick only ever reads your images. It never modifies or deletes them.
- **No clutter in the file.** There is no header and no label. A packed file is just random-looking bytes, and even your file names are encrypted.
- **One file to carry around.** The whole tool is `cipherpick.py`. The only thing it needs is the `cryptography` package.

## Quick start

You need Python 3.9 or newer. On Windows, install it from [python.org](https://www.python.org/downloads/) and tick **Add python.exe to PATH** on the first screen.

```bash
# 1. get the code
git clone https://github.com/Karthi-1008/CipherPick.git
cd CipherPick

# 2. install the one dependency
pip install -r requirements.txt

# 3. run it
python cipherpick.py
```

No git? Click **Code > Download ZIP** on this page, unzip it, and open a terminal in that folder.

CipherPick then asks you everything it needs, one question at a time.

### Packing a folder

```text
  Choose 1 or 2: 1
  Paste the folder that has your images:
  > D:\Photos\Holiday

  Found 412 images, 1.8 GB in total (subfolders included).

  Split into parts? Type a size in MB (for example 50 or 100),
  or press Enter for one single file: 100

  Choose a password (typing is hidden):
  Type it again to confirm:

  Packing   ████████████████████████████ 100.0%  385.2 MB/s  time left 00:00

  Done! Your images are locked.
```

The packed file is saved **next to your images**, as `model.pkl` (or `model-00001-of-00019.pkl`, `model-00002-of-00019.pkl`, ... if you chose a split size).

> **Tip for Windows:** in File Explorer, hold **Shift**, right-click a folder and choose **Copy as path**. Paste that straight into CipherPick. The quote marks are fine, they are ignored.

### Unpacking

Run `python cipherpick.py` again, choose **2**, paste the packed file (any part works) or the folder that holds it, and type your password. Your images appear in a `restored_images` folder next to the packed file, or anywhere you point it.

If you type the wrong password, CipherPick lets you try again (three attempts), and it won't write a single file until the password is right.

## How it works

<p align="center">
  <img src="assets/how-it-works.svg" alt="Folder of images, packed into model.pkl, unpacked into the same images" width="100%">
</p>

1. **Pack.** CipherPick walks your folder (subfolders included) and reads each image as raw bytes. It writes the relative path, the size and the bytes into one stream.
2. **Encrypt.** Your password is stretched into a 256-bit key with scrypt, and the stream is encrypted with AES-256-GCM in 1 MB blocks.
3. **Split (optional).** If you chose a part size, the output is cut into numbered files of about that size.
4. **Unpack.** The same steps run in reverse. Every block is verified before it is used, and every file is written back with its original name and folder.

The exact byte layout is documented in [docs/FORMAT.md](docs/FORMAT.md).

## Good to know

| Question | Answer |
| --- | --- |
| Which images work? | AVIF, JPEG, PNG, GIF, WebP, BMP, TIFF, HEIC/HEIF, SVG, ICO, JPEG 2000/XL and common camera RAW formats (DNG, CR2, CR3, NEF, ARW, ORF, RW2). Other files in the folder are ignored. |
| Will the file be smaller? | No, and it won't be much bigger either. Images like AVIF and JPEG are already compressed, so CipherPick stores them as they are. The overhead is a few bytes per megabyte. |
| How fast is it? | Mostly as fast as your disk. On an ordinary laptop SSD expect hundreds of MB per second. A few hundred photos take seconds. |
| What if I rename the packed file? | A single `model.pkl` can be renamed freely. For split files, keep the generated names and keep every part in one folder. |
| Does it work for videos? | Under the hood it treats every file as plain bytes, so the engine is ready. Version 1 only picks up image files. Videos are planned for version 2. |
| Can it run on macOS or Linux? | Yes. It's plain Python, and the GitHub Actions workflow runs the tests on both Windows and Linux. |

## Security notes

CipherPick is a small, honest tool. Here is exactly what it does and doesn't do.

**What protects your images**

- AES-256-GCM encryption with a fresh random salt per part.
- scrypt key derivation (N = 2^15, r = 8, p = 1), which makes every password guess cost memory and time.
- Authenticated encryption: if anyone edits, truncates or swaps parts of a file, unpacking fails with an error rather than producing damaged pictures.
- File names and folder names are encrypted along with the pictures.

**What to keep in mind**

- **Your password is the whole lock.** A long phrase of several random words beats a short complicated one. There is no reset and no recovery. If it's lost, the images are gone.
- **It looks like a model file on purpose, but that is camouflage and not protection.** The `.pkl` name and the lack of any header only make the file unremarkable. Don't rely on that alone. The encryption is what keeps people out.
- **It is not a real pickle.** `pickle.load` will refuse it. CipherPick never unpickles anything, so a packed file can't run code on your computer.
- Someone holding the file can still see roughly how much data it contains.
- Keep a backup copy of the packed file somewhere safe. A damaged or deleted file can't be rebuilt.
- This project hasn't been through an independent security audit. It uses the well-tested `cryptography` library for all the cryptographic parts.

## Run the tests

```bash
pip install pytest
python -m pytest -q
```

The suite packs and unpacks folders with nested and non-English names, empty files, exact-multiple sizes and split sets. It also checks that wrong passwords, tampering, truncation and missing parts are all caught.

## Roadmap

- [x] **v1.** Images: pack, unpack, password, split parts, progress bar
- [ ] **v2.** Videos and other large files
- [ ] Command-line options for scripting (`--pack`, `--unpack`, `--password-file`)
- [ ] A simple window with buttons, for people who don't like terminals

Ideas and bug reports are welcome. Open an [issue](https://github.com/Karthi-1008/CipherPick/issues), or send a pull request with a test that shows what changed.

## Project layout

```text
CipherPick/
├── cipherpick.py        the whole tool, one file
├── requirements.txt     just "cryptography"
├── docs/FORMAT.md       the byte-level file format
├── tests/               round-trip and tamper tests
├── assets/              logo, banner, diagrams
└── .github/workflows/   runs the tests on Windows and Linux
```

## License

[MIT](LICENSE). Use it, change it, share it.

<p align="center">
  <img src="assets/logo.svg" alt="" width="64"><br>
  Made by <a href="https://github.com/Karthi-1008">A. Karthikeyan</a>
</p>
