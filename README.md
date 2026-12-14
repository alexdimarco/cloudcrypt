# CloudCrypt

CloudCrypt encrypts a folder before your sync service uploads it. You work with ordinary files on your own computers, and the design aims for the service (Nextcloud, Dropbox, OneDrive, iCloud Drive, Google Drive, Syncthing) to receive only encrypted files. That aim is untested, and it relies on the setup recognising which folders your sync client uploads (design section 13, claim C5).

**Status: pre-alpha. The first milestone (M1, foundations and format kit) is built: the [format specification](docs/format-spec.md), the code that writes and reads every vault file, test vectors, a second decoder written from the specification alone, and `cloudcrypt doctor`, which checks a vault folder without changing it. Nothing can yet set up a vault for use or keep a folder in sync. Do not rely on it to protect real data.**

## How it will work

- A small background program, the *agent*, runs for each user on each computer.
- It keeps an ordinary folder, by default `~/CloudCrypt/<name>`, in two-way step with an encrypted *vault folder* that your sync service already carries. You use the ordinary folder with Finder, Explorer or any app.
- Files in the vault folder are written once and never edited, and each is named by a hash of its contents, so by design two devices never overwrite each other (design section 13, claim C3). When two devices edit the same file, both versions are kept.
- No driver, no administrator rights and no mounted drive. Linux, macOS and Windows.
- A command-line tool and an optional setup page talk to the agent over a private local connection. The agent itself runs no web server; the setup page is a separate helper.

## What it does not protect

- The ordinary folder is unencrypted on each of your computers, and the whole setup needs roughly twice the disk space of your files at the start. The owner accepted this trade-off on 2026-12-08 (design section 0, item 7, and section 14, decision 2).
- The sync service can still see that a vault exists, roughly how much changed and when, and the sizes of the encrypted files. It cannot read your files' contents, names or folder structure (design sections 3 and 6.7).
- Out of scope: a device that is compromised while unlocked, sharing between people, selective sync, and taking back data a lost device already holds (design section 3).

## Read the design

- [The design](docs/design-alpha-architecture.md): start with section 0 and the "In pictures" section.
- [Its pre-code review](docs/review-alpha-architecture-predesign.md): verdict "go, with conditions".

Both documents were drafted by AI agents (Claude) at the owner's direction, and each records its own sources and what it did not check.

## Plan

Six milestones to a usable alpha (design section 12). The owner's rulings of 2026-12-08 and the results of the first platform experiments are recorded in the design and its review. Milestone M1 built the file-format kit: the encryption calls, the byte layouts with their specification and test vectors, and continuous testing on Linux, macOS and Windows; its adversarial review is in [docs/review-m1-adversarial.md](docs/review-m1-adversarial.md). Milestone M2, next, builds the tree of files from the records and the commit path.

## Build and test

Go 1.26 or newer. The three allowed Go modules are vendored, so no download is needed.

```sh
go test ./...
```

How changes are made and reviewed: [CONTRIBUTING.md](CONTRIBUTING.md). Reporting a security flaw: [SECURITY.md](SECURITY.md).

## License

Copyright 2026 DiMarco Technology Solutions Inc

[Mozilla Public License 2.0](LICENSE). In short, and the license text governs: CloudCrypt can be built into software under any license, but anyone who distributes it must make the source of CloudCrypt's own files, with their changes, available under this license.
