<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <img alt="rusty-detect" src="assets/logo-light.svg" width="440">
</picture>

**Keep passwords, API keys and tokens out of your git repository.**

A drop-in replacement for [detect-secrets](https://github.com/Yelp/detect-secrets) that scans whole projects 16 to 67 times faster.

[![Tests](https://github.com/RamezSaafi/rusty-detect/actions/workflows/ci.yml/badge.svg)](https://github.com/RamezSaafi/rusty-detect/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
![Linux, macOS, Windows](https://img.shields.io/badge/runs%20on-Linux%20%7C%20macOS%20%7C%20Windows-555)

[Get started](#get-started) ·
[Everyday use](#everyday-use) ·
[What it finds](#what-it-finds) ·
[Switching from detect-secrets](#switching-from-detect-secrets) ·
[Help](#help)

</div>

It's easy to commit a password by accident, and hard to take it back: once pushed, it stays in
the history for anyone to find. rusty-detect checks your code before that happens.

<p align="center">
  <img alt="A git commit stopped by rusty-detect, because line 1 of deploy.py contains a secret" src="assets/demo.svg" width="760">
</p>

- **Fast.** Checking a changed file takes 0.04 seconds, and all 32,000 files of Kubernetes take one.
- **Made for existing projects.** It remembers what's already there, and only stops what's new.
- **Looks into the past.** It can search every old commit for secrets that were deleted since.
- **Easy to switch to.** Your detect-secrets baselines, options and plugins keep working.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/speed-dark.svg">
    <img alt="Time to scan. flask: 1.4 s with detect-secrets, 0.08 s with rusty-detect. django: 10.8 s and 0.25 s. home-assistant: 57.0 s and 1.1 s. kubernetes: 62.9 s and 0.94 s." src="assets/speed-light.svg" width="780">
  </picture>
</p>

<details>
<summary>All measurements</summary>

| | detect-secrets 1.5.0 | rusty-detect 0.1.0 | |
|---|--:|--:|--:|
| flask (236 files) | 1.37 s | 0.08 s | 16x |
| django (7,109 files) | 10.8 s | 0.25 s | 44x |
| home-assistant (31,845 files) | 57.0 s | 1.08 s | 53x |
| kubernetes (32,124 files) | 62.9 s | 0.94 s | 67x |
| django, 4 threads | 27.5 s | 0.28 s | 99x |
| kubernetes, 4 threads | 187 s | 1.25 s | 150x |
| pre-commit hook, 1 file | 0.32 s | 0.04 s | 8x |

Median times on Windows 10 with an i7-14700KF, using all 28 threads unless noted. Both ran with
`--no-verify`, on files that had been read before. The first scan after starting the computer
is slower, as it waits for the disk.

</details>

## Get started

### 1. Install

You need `git`, and one of these:

**A download**, from the [latest release](https://github.com/RamezSaafi/rusty-detect/releases/latest),
for Linux, macOS or Windows. Unpack it, and move `rusty-detect` and `rusty-detect-hook` to a folder
in your `PATH`.

**Or [Rust](https://rustup.rs)** 1.85 or newer, which builds it in about a minute:

```sh
cargo install --locked --git https://github.com/RamezSaafi/rusty-detect
```

Check that it worked with `rusty-detect --version`.

### 2. Record what's already there

In your project:

```sh
rusty-detect scan > .secrets.baseline
```

This file is your **baseline**: a list of the secrets found so far. It holds hashes rather than
the secrets themselves, so commit it along with your code. From now on, only secrets that
aren't in it will stop you.

> [!NOTE]
> Some kinds of secrets are checked with the service they belong to, such as AWS or Slack, to
> see if they work. Add `-n` to keep everything on your machine.
> [More about this](#are-my-secrets-sent-anywhere)

### 3. Go through the findings

```sh
rusty-detect audit .secrets.baseline
```

It shows you each finding and asks whether that string *should be committed*:

| Press | If it's |
|:-:|---|
| `y` | fine to have in the code, like a made-up password in a test |
| `n` | **a real secret** |
| `s` | something you want to decide later |

Found a real one? [Here's what to do](#i-found-a-real-secret-now-what).

### 4. Block new ones

Install [pre-commit](https://pre-commit.com), and add this to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/RamezSaafi/rusty-detect
    rev: v0.1.2
    hooks:
      - id: rusty-detect
        args: ['--baseline', '.secrets.baseline']
```

Then turn it on, and commit both files:

```sh
pre-commit install
git add .pre-commit-config.yaml .secrets.baseline
git commit -m "Check for secrets"
```

That's it. 🎉 Every commit is now checked. The first one takes a minute, while pre-commit builds
the hook.

## Everyday use

### It stopped my commit, but that's not a secret

Add a comment to the line:

```python
password = "only-for-tests"  # pragma: allowlist secret
```

Or put one above it:

```python
# pragma: allowlist nextline secret
password = "only-for-tests"
```

### I found a real secret, now what?

1. **Replace it first.** Revoke the key or change the password where it's used. If it was ever
   pushed, assume that somebody has it. Deleting the line doesn't help, as it stays in the
   history.
2. Move the new one out of the code, into an environment variable or a secrets manager.
3. [Update the baseline](#commands).

GitHub explains how to
[remove it from the history](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)
as well.

### Commands

| To | Run |
|---|---|
| update the baseline, keeping your answers | `rusty-detect scan --baseline .secrets.baseline` |
| search past commits for secrets that aren't in it | `rusty-detect history --baseline .secrets.baseline` |
| print the secrets themselves | `rusty-detect audit --report .secrets.baseline` |
| try out a single line | `rusty-detect scan --string "password = 'hunter2'"` |
| scan a folder that isn't in git | `rusty-detect scan --all-files path/to/folder` |
| get results for other tools, in SARIF format | `rusty-detect scan --sarif > results.sarif` |

To change what's reported, add options when you update the baseline. They're saved in it, so the hook
follows them too:

```sh
rusty-detect scan --baseline .secrets.baseline --exclude-files "^tests/"
rusty-detect scan --baseline .secrets.baseline --disable-plugin KeywordDetector
```

`--help` after any command lists all options.

### Check pull requests too

Hooks only run for those who install them. To check everyone's changes with GitHub Actions, add
`.github/workflows/secrets.yml`:

```yaml
name: Secrets
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - run: cargo install --locked --git https://github.com/RamezSaafi/rusty-detect --tag v0.1.2
      - run: git ls-files -z | xargs -0 rusty-detect-hook --baseline .secrets.baseline
```

This also fails if the line numbers in the baseline are out of date, which the hook takes care of.

## What it finds

| | |
|---|---|
| **Cloud** | AWS, Azure Storage, IBM Cloud, IBM Cloud Object Storage, Cloudant, SoftLayer |
| **Code and packages** | GitHub, GitLab, npm, PyPI, Artifactory |
| **Messages** | Slack, Discord, Telegram, Twilio, SendGrid, Mailchimp |
| **Payments** | Stripe, Square |
| **AI** | OpenAI |
| **General** | private keys, JSON Web Tokens, passwords in URLs, public IP addresses |
| **By name** | values given to names like `password`, `api_key` or `secret` |
| **By looks** | strings in quotes that are too random to be words |

The last one is the most likely to be wrong. If it finds too much, raise its limits:
`--base64-limit` (4.5 by default) and `--hex-limit` (3.0), both up to 8.

### Add your own

Write a detector in Python, the same way as for detect-secrets:

```python
# acme.py
import re

from detect_secrets.plugins.base import RegexBasedDetector


class AcmeTokenDetector(RegexBasedDetector):
    secret_type = 'Acme Token'
    denylist = [re.compile(r'acme_[0-9a-f]{16}')]
```

Try it on a file:

```sh
rusty-detect scan --plugin acme.py path/to/file
```

To use it for every commit, add it to the hook: `args: ['--baseline', '.secrets.baseline', '--plugin', 'acme.py']`.

This needs Python, but not detect-secrets. Functions that decide what to ignore work too, with
`--filter`.

## Switching from detect-secrets

Keep your `.secrets.baseline`, and replace `detect-secrets` with `rusty-detect` and
`detect-secrets-hook` with `rusty-detect-hook`. Options, exit codes, plugins and filters are the
same. You can go back at any time, as the baseline works with both.

**What you gain**

- `history`, to search past commits. All 53,000 of django's take 6 seconds.
- `--sarif`, for code scanning tools.
- Files with non-ASCII names are scanned, rather than skipped.
- On Windows, files are read as UTF-8, so many are no longer skipped. detect-secrets uses the
  system's encoding there, and says nothing about files it can't read.
- Baselines made with `>` in Windows PowerShell can be read.
- A scan fails if git can't list the files, rather than reporting that all is well.
- A secret isn't dismissed because the service that would check it is down.
- `scan` works in a subdirectory of a repository, and `--only-allowlisted` copes with empty
  files.

**What's different**

- On Windows, expect more findings than before, from the files that used to be skipped. Set
  `PYTHONUTF8=1` for detect-secrets to get the same ones from it.
- Files that aren't UTF-8 are skipped, as detect-secrets does where UTF-8 is the default. On
  Windows, they're read as cp1252 instead if they look like text.
- `-C` reports paths relative to the directory it's given.
- The gibberish filter is only on if you use `--gibberish-limit` or `--gibberish-model`.
  detect-secrets turns it on if its optional dependency is installed.
- There's no Python library to import, and no `format_scan_result`.

<details>
<summary>How do you know the results are the same?</summary>

They were compared with detect-secrets 1.5.0 on flask, django, kubernetes, home-assistant,
ansible, gitleaks and detect-secrets itself, on 10,000 generated files, and on about 280,000
files from those projects damaged at random. Each was scanned with default settings and with limits low
enough to give up to 689,000 findings. Apart from the non-ASCII file names mentioned above, the
results were the same. That was before cp1252 files were read on Windows, which can add findings
there.

Part of this is repeated on Linux, macOS and Windows for every change. To do it for a project of
yours, with detect-secrets installed (the script runs it in Python's UTF-8 mode, `PYTHONUTF8=1`):

```sh
cargo build --release
python tests/compare.py target/release path/to/project
```

</details>

## Help

### Are my secrets sent anywhere?

Only to the service they seem to belong to, and only for AWS, Cloudant, IBM Cloud, Mailchimp, Slack,
SoftLayer, Stripe and Telegram. This is what detect-secrets does as well: it asks the service whether
the secret works, and drops it if not. Everything else stays on your machine.

To turn this off, add `-n` (`--no-verify`) to `scan` and `history`, and `'--no-verify'` to the
`args` of the hook.

### `rusty-detect` isn't found after installing

With Rust, it's in `~/.cargo/bin`, or `%USERPROFILE%\.cargo\bin` on Windows. Open a new terminal, and
if that doesn't help, add this folder to your `PATH`.

### macOS won't open the download

The programs aren't signed with an Apple certificate, so macOS may block them. To allow them, run
this where you unpacked them:

```sh
xattr -d com.apple.quarantine rusty-detect rusty-detect-hook
```

### It says "not a git repository"

By default, only files tracked by git are scanned. Run it inside a repository, or add `--all-files`.

### A new file isn't scanned

Git doesn't know about it yet. Run `git add` first, or add `--all-files`.

### Something else

[Open an issue](https://github.com/RamezSaafi/rusty-detect/issues). Please replace any real secrets
in it with made-up ones.

## Contributing

Bug reports, ideas and pull requests are welcome. To build and test it:

```sh
git clone https://github.com/RamezSaafi/rusty-detect
cd rusty-detect
cargo test
```

If it finds something that detect-secrets doesn't, or the other way round, and it isn't listed
[above](#switching-from-detect-secrets), that's a bug.

## License

[Apache 2.0](LICENSE). rusty-detect builds on the work of Yelp's
[detect-secrets](https://github.com/Yelp/detect-secrets) and others, listed in [NOTICE](NOTICE). It
isn't affiliated with Yelp.
