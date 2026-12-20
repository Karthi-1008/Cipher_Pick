# CipherPick file format

This page describes exactly what is inside a packed file, so you can audit it,
write your own reader, or just satisfy your curiosity. The format is small on purpose.

## At a glance

A packed set is one file (`model.pkl`) or several numbered parts
(`model-00001-of-00004.pkl`, `model-00002-of-00004.pkl`, ...). Every part has the
same layout:

```
+----------------+---------------------------+-----+---------------------------+
| salt (16 bytes)| block 1 (1 MB + 16 tag)   | ... | last block (shorter)      |
+----------------+---------------------------+-----+---------------------------+
```

There is no magic number, version field or length field. Apart from its size, a part
looks like random bytes.

## Key and encryption

| Item | Value |
| --- | --- |
| Cipher | AES-256-GCM (authenticated encryption) |
| Key derivation | scrypt, N = 2^15, r = 8, p = 1, 32-byte key |
| Salt | 16 random bytes, new for every part, stored at the start of the part |
| Block size | 1 MiB of plaintext per block, plus the 16-byte GCM tag |
| Nonce | The block number inside the part, as a 12-byte big-endian integer |
| Associated data | `0x00` for every block, `0x01` for the last block of a part |

Each part has its own salt, so each part has its own key and block numbers can safely
restart at 0 in every part.

The associated-data byte is how truncation is caught: if someone cuts blocks off the end of
a part, the new last block was encrypted with `0x00` and fails authentication.

## What is inside the encrypted stream

When all parts are decrypted and joined in order, the plaintext is a sequence of records:

```
[4 bytes]  length of the relative path, big-endian   (0 means "end of data")
[n bytes]  relative path, UTF-8, forward slashes
[8 bytes]  size of the file, big-endian
[size]     the raw bytes of the file
```

The stream ends with a record whose path length is `0`.

Because paths are inside the encrypted stream, file names and folder structure are hidden
too, not just the file contents.

## Splitting

Parts are cut by size after encryption blocks are formed: a part holds
`floor(part_size / (1 MiB + 16))` blocks (at least one). A single file can therefore
continue from the end of one part into the start of the next. All parts are needed to
restore, and they are read in numeric order.

## File types

Records are plain bytes, so any kind of file can be stored: the format never looks at a
file's extension or content. (Version 1.0 only chose image files when packing; the format
itself is unchanged, so packed files from 1.0 open in 1.1 and the other way round.)

## What an observer can still see

- The approximate total size of what you packed, and how many parts there are.
- File timestamps and file names of the packed output itself (`model-00001-of-00004.pkl`).

## Not a real pickle

The `.pkl` extension is only there so the file blends in next to other exported model files.
The contents are not a Python pickle, and `pickle.load` will fail on it. CipherPick never
unpickles anything, which also means a packed file can't run code on your machine.
