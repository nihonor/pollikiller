# Repo Malware Scanner

A desktop program that scans a computer for **Pollilider**, a hidden-loader malware that spreads
through force-pushed git commits (campaign tag `A9-13166`), lists what it finds, and cleans it up.
Inside git repositories it also flags other signs of malicious code.

## Download

Get the latest version for Windows, Linux or macOS from the
[releases page](https://github.com/nihonor/pollikiller/releases/latest). No Python is needed.

| System | File | First run |
|---|---|---|
| Windows 10/11 | `RepoMalwareScanner-windows.exe` | SmartScreen: **More info**, then **Run anyway** |
| 64-bit Linux | `RepoMalwareScanner-linux` | `chmod +x RepoMalwareScanner-linux`, then run it |
| macOS (Apple silicon) | `RepoMalwareScanner-macos.zip` | Unzip, right-click the app, **Open**, then **Open** |

The programs are not code-signed, which is why each system warns on first run. The single-file
Windows and Linux programs take 15 to 20 seconds to open.

## What it does

- **Scans** git repositories (every text file), plain folders (script and config files) and
  `.zip`/`.tar` archives, on the whole computer or in one folder.
- **Finds** code hidden at the end of a line after a long run of spaces, dropped `config.bat`
  files, the `.gitignore` trace, infected branches, and the loader's hidden `node -i` process.
- **Cleans** on request: cuts the hidden code off, moves dropped files and infected archives to a
  backup folder, and stops the hidden process. Every changed file is backed up first.

### Other malicious code

Inside git repositories the scanner also reports, as **Suspicious code**, things that malware in
source code commonly uses and ordinary code rarely does. These are reported for a person to check;
the scanner never changes them.

| Check | What is flagged |
|---|---|
| Hidden text-direction characters | Unicode controls that make code display differently from what runs |
| Decode-and-run | `eval(atob(…))`, `exec(base64.b64decode(…))`, `base64 -d \| sh`, PowerShell `-enc` |
| Install scripts | `preinstall`/`install`/`postinstall` in `package.json` that download or decode something |
| Git hooks | Hooks in `.git/hooks` that use `curl`, `wget`, `base64 -d` and similar |
| VS Code tasks | Tasks set to run when the folder is opened |

**Check packages online** (off by default) reads `package-lock.json`, `yarn.lock` and pinned
`requirements.txt` files and asks the public [OSV](https://osv.dev) database whether any exact
package version is recorded as malware. Only package names and versions are sent. It reports
malware records (`MAL-…`), not ordinary security vulnerabilities.

### Secrets committed to git

**Find secrets** (on by default, works offline) reports passwords, keys and tokens written into
files that git tracks, as **Exposed secret**:

- recognisable formats: AWS, GitHub, GitLab, Slack, Stripe, Google, npm, SendGrid and Telegram
  keys, and private key files
- passwords inside database addresses (`postgres://user:password@host`)
- values assigned to names such as `password`, `secret`, `api_key` and `token`, when the value
  looks like a real secret and the file is not a test, example, document or translation

Each row says whether the value is also on a remote branch ("Pushed"), in which case it has to be
changed at the service it belongs to: deleting the line leaves it in git history. Files that git
ignores, such as a local `.env`, are not reported, because that is where secrets belong. Only the
first characters of a value are ever shown or saved. Older commits are not searched, only the
files as they are now.

These checks are a short list of well-known tricks, not a full security audit: a clean result does
not mean the code is safe.

It cannot undo what the malware did while it ran, and it does not know what the malware's later
stages look like. A clean result is not proof that a computer is clean. If hidden code ever ran,
change that computer's GitHub password, tokens and SSH keys from a different machine.

## Disk cleanup

The **Disk cleanup** button opens a second window that finds space to reclaim. It lists; nothing is
deleted until you select rows and confirm. Deleted files do not go to the recycle bin.

- **Build leftovers** in projects not touched for 30 days or more (the number can be changed):
  `node_modules`, Rust and Maven `target`, Python virtual environments and `__pycache__`, `.next`
  and similar caches, Gradle `build` and `.gradle`, and the shared Gradle download cache. A folder
  only counts next to the project file that creates it (`node_modules` beside `package.json`, and
  so on). `build` and `dist` are listed only inside a git repository, and only when git tracks
  nothing in them.
- **Duplicate repositories**: the same remote cloned into more than one folder. A clone that holds
  uncommitted files, commits never pushed, stashes, or ignored files such as `.env` is marked
  "Check by hand" and cannot be deleted from here.
- **Duplicate archives**: identical `.zip`, `.tar`, `.rar` and `.7z` files of 1 MB or more, and old
  archives named like a repository on the same computer.

One copy of every set of duplicates is always kept. `--cleanup FOLDER [--days N] [--report FILE]`
prints the same list without a window and never deletes.

## Tests

`python tests/run.py` runs the tests; they need only Python and git. Each test builds throwaway
folders and repositories in a temporary directory, with made-up text in the shape of the malware
and of secrets. The build runs them on Windows, Linux and macOS before it builds each program, so a
release is only published from code that passed on Windows and Linux.

## Updates

Every push to `main` builds all three programs and publishes them as a new release
(`.github/workflows/build.yml`). The version number is `1.0.<build number>`.

An installed copy asks GitHub for the latest release when it starts. If that release is newer,
an **Update** button appears in the top bar. Pressing it downloads the new program, checks it
against the SHA-256 published with the release, swaps the program file, and restarts.

- The check is a single anonymous request to `api.github.com`. Nothing about the computer or its
  scans is sent.
- Without a window: `RepoMalwareScanner-windows.exe --self-update`.

## Deleting files

Select one or more rows (Ctrl or Shift while clicking, or Ctrl+A for all) and press **Delete selected**,
the Delete key, or right-click. Each whole file is moved into the backup folder, so it can be put back.
Only rows that are a file can be deleted; branches, processes and packages are left alone. For an
infected file inside a project, **Clean selected** is usually better: it keeps the file and removes
only the hidden code.

## Ignore list

Some findings are a judgement call: a demo password in seed data, a build script that really does
decode something. Right-click such a row and choose **Not a problem** (or use the button under the
list) and it is left out of this and later scans.

- Only "Needs review", "Suspicious code" and "Exposed secret" rows can be hidden. Malware, infected
  branches and malicious packages always stay in the list until they are dealt with.
- A hidden row comes back by itself if the file gets a different problem, for example a second
  secret. Moving lines around does not bring it back.
- **Ignored** above the list shows everything that is hidden and lets you stop ignoring it.
- The list is a file on this computer (`ignored.json`, next to the history). It holds the masked
  text only, never a secret itself.
- `--scan` leaves ignored findings out as well and says how many; add `--show-ignored` to list them.

## History

Every scan is saved in a file in the user's own profile, never on a server:

| System | Location |
|---|---|
| Windows | `%LOCALAPPDATA%\RepoMalwareScanner\history.json` |
| macOS | `~/Library/Application Support/RepoMalwareScanner/history.json` |
| Linux | `~/.local/share/repo-malware-scanner/history.json` |

The **History** button shows past scans and can clear them. The file keeps the latest 200 scans.

## Running from source

```
python repo-malware-scanner.py                           # the window (python3 on Linux and macOS)
python repo-malware-scanner.py --scan FOLDER --report report.txt    # no window, report only
```

Only Python's standard library is needed. On Linux install the window toolkit once:
`sudo apt install python3-tk`. In `--scan` mode the exit code is 1 when an infection is found.

## Building by hand

PyInstaller cannot build for another operating system, so each build runs on its own system.

| System | Command | Result |
|---|---|---|
| Windows | double-click `build-windows.bat` | `dist\RepoMalwareScanner.exe` |
| Linux | `sudo apt install python3-tk python3-venv`, then `bash build-linux-macos.sh` | `dist/RepoMalwareScanner` |
| macOS | `bash build-linux-macos.sh` | `dist/RepoMalwareScanner.app` and a zip of it |

## Files

| File | Purpose |
|---|---|
| `repo-malware-scanner.py` | The whole application, in one file |
| `.github/workflows/build.yml` | Builds and publishes a release on every push to `main` |
| `tools/stamp_version.py` | Writes the release number into the application during a build |
| `build-windows.bat`, `build-linux-macos.sh` | Manual builds |
| `website/index.html` | Download page that always links to the newest release |
| `tools/server-sync.sh` | Runs on the web server every 5 minutes and copies the download page from `main` when it changes |
