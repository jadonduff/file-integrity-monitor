# file-integrity-monitor

A command line tool (with optional web UI) that establishes the integrity of file(s) using hash values to alert users when file(s) or a directory undergoes changes. Each scan also records a CRC32 and the stored content of every file (so a change can be traced to the file and lines that differ), and saves several hashes per file.

## Website setup

```bash
# 1. Build and run the docker container
docker build -t hash .
docker run -it -p 6767:6767 hash
# 2. Start up the server
python server.py
# 3. Open the webserver
http://127.0.0.1:6767/
```

The web UI invokes `hashcheck.py` on the path you provide and returns its output.

## CLI Usage

Requires Python 3.11 or newer and [`py7zr`](https://pypi.org/project/py7zr/):

```bash
python3 -m pip install py7zr
python3 hashcheck.py <file/directory> [--analyze] [--detect-encryption]
```

The first scan of a path stores a baseline. Later scans report whether the path
changed and replace the baseline with the new state.

| Flag                  | Effect                                                                           |
| --------------------- | -------------------------------------------------------------------------------- |
| `--analyze`           | Also runs `binwalk -E -N` (entropy analysis) on each file and stores its output. |
| `--detect-encryption` | Also runs encryption detection on each file and stores the result.               |

Flags may appear before or after the path and are not counted as arguments.

### What a scan does

- **Hash:** SHA-256 of a file, or of an in-memory 7z archive of every file in a directory.
- **CRC32:** read from the same 7z archive for every file. A changed value prints
  `CRC mismatch for <file>`.
- **Content diff:** the text of every file (up to 1 MiB) is stored. When a file changes, a
  unified diff against its previous text is printed. In a directory scan the diff is printed
  for each changed file, named in `File content has changed! File: <name>`.
- **Multiple hashes:** MD5, SHA-256, SHA-512, BLAKE2b and BLAKE2s of every scanned file.

### Cache files

Written to a `cache/` directory next to `hashcheck.py`. Every cache is keyed by the full
path of the file (or directory, in `hashes.json`) and written atomically.

| File               | Contents                                                                         |
| ------------------ | -------------------------------------------------------------------------------- |
| `hashes.json`      | SHA-256 of each scanned file, or of the 7z archive of a scanned directory.       |
| `crc.json`         | CRC32 of each file.                                                              |
| `content.json`     | Text of each file. Non-UTF-8 files are stored as the `repr` of their bytes.      |
| `multihashes.json` | The five hashes per file, plus `analysis` and `encryption` when those flags ran. |

`content.json` holds a copy of every scanned file, so treat the cache directory as sensitive.

### Binwalk analysis (`--analyze`)

`binwalk` must be on `PATH`; if it is not, the entry is recorded as `binwalk not installed`
and the scan continues. If it fails, its exit code and stderr are recorded. The flags
`-E -N` are confirmed for binwalk 2.x. Binwalk 3.x is a rewrite whose flags were not
verified; adjust the command in `run_analysis` if needed. This is the only entropy
analysis in the tool.

### Encryption detection (`--detect-encryption`)

Uses only the standard library and reads at most the first 8 MiB of each file:

- **Signatures:** OpenPGP/GPG armor, PKCS#8 encrypted keys, OpenSSL `Salted__`, LUKS,
  PKCS#7/CMS (DER) enveloped and encrypted data, the encryption flag of the first ZIP entry,
  and the Windows NTFS encrypted (EFS) attribute.
- **Statistics per 4 KiB block:** chi-square byte uniformity with a confidence interval, a
  confidence interval on the mean byte, and the NIST SP 800-22 frequency, block frequency,
  runs and cumulative sums tests. A block is random-like only if all of them pass
  (a HEDGE-style combination, not a reproduction of the published tool).
- **Change points:** CUSUM over the per-block results locates where a file switches between
  structured and random-like regions (`regions` in the output).
- **Structure:** whether the size is a multiple of 8 or 16 bytes, and the zlib compression ratio.
- **Compressed formats:** gzip, bzip2, xz, 7-Zip, ZIP, RAR, Zstandard, PNG and JPEG signatures
  stop random-like data being reported as encrypted.

Statistics cannot separate encrypted data from truly random or strongly compressed data.
In testing, deflate and bzip2 output was distinguishable, but xz/LZMA output without its
magic bytes looked identical to encrypted data, so the verdict says "likely". Not implemented:
the NIST approximate-entropy test (an entropy measure), binary OpenPGP packet headers and
PEM-armored PKCS#7.

## Automated tests

Use Python 3.14 (the application's documented runtime):

```bash
# Local
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements-test.txt
.venv/bin/python tests/run_suite.py

# Or via Docker
docker build -t hash .
docker run -it -p 6767:6767 hash
python tests/run_suite.py
```

With that environment activated, `python tests/run_suite.py` also runs the
complete suite. The runner works from any working directory when invoked by its
absolute path and exits with pytest's exit code. It prints verbose output and
replaces `pytest-output.txt`, `junit.xml`, and `summary.txt` under `tests/results/`.
Generated reports are ignored by Git; `.gitkeep` preserves the directory.
For focused debugging, run `.venv/bin/python -m pytest tests/test_files.py -v`.

Every application test copies `hashcheck.py` into its own pytest temp
directory and invokes it with the current Python interpreter. Pytest manages
temp directories using standard cleanup/retention policy. Tests use the standard
library with pytest (plus `py7zr`) and are suitable for Docker containers.

### Confirmed behavior and limitations

- Invalid argument counts and nonexistent paths print usage but exit with status
  zero. A nonexistent path also creates an empty cache.
- Directory hashes cover a 7z archive of the files, which includes file
  timestamps and permissions, so a timestamp-only change alters the hash.
- Detected modifications automatically replace the saved baseline. A following
  unchanged scan reports no change.
- `content.json` is limited to 1 MiB per file; larger files skip the content
  diff.
- Malformed JSON and tested non-object cache values can cause an uncaught
  exception and nonzero exit, leaving the cache untouched.
- Unreadable files cause an uncaught `PermissionError` when permissions are
  enforced.

## Authors / Project

- Class: CYB3801 Intro to Cybersecurity
- Project: Final
- Contributors include Jadon Duff, Jacob Ewasko, Justin Bower
- Hardware verified: Apple M5 Pro (64GB), AMD Ryzen 9 7940HX (48 GB)
- Software verified: Python 3.14.3 / 3.13.x
