# rusty-detect

Finds passwords, API keys and tokens in your code, so that they don't end up in your
repository. It's a Rust reimplementation of Yelp's
[detect-secrets](https://github.com/Yelp/detect-secrets): same findings, same
`.secrets.baseline` files, same plugins, in a fraction of the time.

| | detect-secrets 1.5.0 | rusty-detect | |
|---|--:|--:|--:|
| flask (236 files) | 1.24 s | 0.08 s | 17x |
| django (7,109 files) | 9.6 s | 0.22 s | 44x |
| home-assistant (31,845 files) | 55.2 s | 1.04 s | 53x |
| kubernetes (32,124 files) | 62.8 s | 0.91 s | 69x |
| django, 4 threads | 27.5 s | 0.27 s | 103x |
| kubernetes, 4 threads | 186 s | 1.22 s | 153x |
| pre-commit hook, 1 file | 0.32 s | 0.04 s | 8x |

Median times on Windows 10 with an i7-14700KF (28 threads), both with `--no-verify`.

## Install

With [Rust](https://rustup.rs) 1.85 or newer:

```sh
cargo install --git https://github.com/RamezSaafi/rusty-detect
```

This gives you `rusty-detect` and `rusty-detect-hook`. They need `git` to list files, and
`curl` to check whether secrets work.

## Use

Record what's in the repository today. This is the baseline:

```sh
rusty-detect scan > .secrets.baseline
```

Go through it to label what's a real secret:

```sh
rusty-detect audit .secrets.baseline
```

Then block new ones with [pre-commit](https://pre-commit.com):

```yaml
repos:
  - repo: https://github.com/RamezSaafi/rusty-detect
    rev: v0.1.0
    hooks:
      - id: rusty-detect
        args: ['--baseline', '.secrets.baseline']
```

To allow a line, add `# pragma: allowlist secret` to it, or
`# pragma: allowlist nextline secret` above it.

Some other things it can do:

```sh
rusty-detect scan --baseline .secrets.baseline     # rescan, keeping the labels
rusty-detect scan --string 'password = "hunter2"'  # try a single line
rusty-detect audit --report .secrets.baseline      # list the secrets themselves
rusty-detect history                               # search every past commit
rusty-detect scan --sarif > results.sarif          # for GitHub code scanning
```

`--help` after any command lists its options.

### Secrets are checked online

As in detect-secrets, AWS, Cloudant, IBM Cloud, Mailchimp, Slack, SoftLayer, Stripe and
Telegram credentials are checked with the service, and dropped if they don't work. **That
sends them over the network, to the service they seem to belong to.** Use `--no-verify`
(`-n`) to keep everything on your machine.

## Compared with detect-secrets

Switching takes no changes: options, baselines, exit codes, and plugins and filters written
in Python all work as they are. Python is only needed if you use the latter.

What it adds:

- **`history`** finds secrets in past commits, including those deleted since. All 53,000
  commits of django take 6 seconds.
- **`--sarif`** prints results for GitHub code scanning and similar tools.
- Files with non-ASCII names are scanned. detect-secrets skips them.
- Files are read as UTF-8 everywhere. On Windows, detect-secrets reads them in a legacy encoding
  and skips many, unless `PYTHONUTF8=1` is set, as it was for the comparisons here.
- It fails if git can't list any files, rather than reporting that all is well.
- A service being down doesn't make a secret count as invalid.
- `scan` works from a subdirectory of a repository, and `--only-allowlisted` copes with
  empty files.

What's different:

- `-C` reports paths relative to the directory it is given.
- The gibberish filter is only on if `--gibberish-limit` or `--gibberish-model` is used.
  detect-secrets turns it on if its optional dependency is installed.
- There is no Python library to import, and no `format_scan_result`.

Scan results were compared with detect-secrets 1.5.0 on flask, django, kubernetes,
home-assistant, ansible, gitleaks and detect-secrets itself, on 10,000 generated files, and
on about 280,000 files from those projects damaged at random. Each was scanned with default
settings and with entropy limits low enough to produce up to 689,000 findings. Apart from the
file names mentioned above, they were the same. Linux gives the same results as Windows. [tests/compare.py](tests/compare.py) repeats
part of this for any repository.

## License

Apache 2.0. See [NOTICE](NOTICE) for the projects this is derived from.
