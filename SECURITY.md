# Security policy

## Status

CloudCrypt is pre-alpha. There is no release, so no version is supported, and nothing can create or open a vault yet. Do not rely on it to protect real data.

The threat model below is what the design requires (`docs/design-alpha-architecture.md`, section 4). It states the aim, not tested behaviour: none of these protections is complete or tested yet.

## Threat model

CloudCrypt aims to keep the contents, names and folder structure of your files from the storage provider and the sync client that carry your vault folder. In the design, each boundary below has one place in the code that enforces it and a test that pins it.

- **T1. A hostile or careless storage provider or sync client.** It can read, delete, truncate, duplicate, reorder or rename files, serve old versions and swap in empty placeholders. One package, `internal/wire`, parses bytes from the vault folder: it caps sizes, never panics, and checks every object with authenticated encryption (encryption that also detects any change) before using it. File names carry no meaning.
- **T2. Other accounts on the same computer.** The agent's run folder and its socket are open only to your account, the agent checks that each connection comes from your account, and no secret is ever put in a command line or an environment variable. On Windows this relies on the access list of your profile folder.
- **T3. Web pages and the browser.** The core program runs no web server. Only the separate setup-page helper listens, on your computer's loopback address. It accepts a request only with a session token in a request header (never a cookie), checks the Host name against an allowlist, serves a strict content security policy, and shows file names as text.
- **T4. Other programs and the supply chain.** One package, `internal/platform/spawn`, starts other programs: with argument lists, no shell, a cleaned environment, and secrets on standard input. CloudCrypt downloads no programs, and its Go modules are limited to an allowlist (`docs/dependencies.md`).
- **T5. Plaintext reaching the synced folder.** One package, `internal/plainout`, writes plaintext to disk. It compares places by file identity, not by path text. It refuses a mirror folder that contains the vault folder or sits inside it, and it refuses to put the mirror, the recovery-key file or any other plaintext inside a sync client's folder that it detects, or inside a folder that contains one. Detection covers only the sync clients it knows, and is best effort.
- **T6. Tampering with local state, or a compromised device: conceded.** The agent's memory, the key stored in the system keychain, the mirror folder and the local state are readable by anything that runs as you. The mirror folder holds your files unencrypted on each device, a trade the owner accepted (design decision 2). CloudCrypt says so at first run, checks for full-disk encryption where it can, and warns when it is off; it never blocks.
- **T7. Rollback or replay by the provider.** Detection only. Each device remembers the newest key-file generation it has authenticated and the change-log segments it has seen, and each device numbers its segments and chains them together inside the encryption. A seen segment that goes missing, or an older copy of the folder served after a newer one, is reported. A provider that withholds the newest segments of every device at once cannot be detected (design 6.6).

What the provider can still learn (design 6.7): that a vault exists; its format version and password-hashing settings; roughly how often the password or key changed; the number, sizes and times of the encrypted files, so roughly how much changed and when, and how big a large file is; and, from timing, an estimate of how many devices you use. It cannot read file names, folder structure, file types or contents.

## Out of scope

These are non-goals of the design (section 3). A report about them is welcome as an issue, but it is not a vulnerability:

- A device that is compromised while unlocked, or a person who has the password and hostile intent.
- Hiding that a vault exists, its approximate size or when it changes.
- A provider that withholds the newest files, which can be detected only in part (design 6.6).
- Taking back data that a lost device already holds. Replacing the key protects only what is written afterwards (design 8.5).
- Sharing between people, selective sync and a mounted drive, which the alpha does not offer.

Two more limits the design states:

- Changing the password does not retire the old one. Older key files stay in the vault folder and in the provider's history, so the old password and the old recovery key still open them; only replacing the key protects files written after it (design section 2, J6).
- Go cannot guarantee that a key is wiped from memory (design 5.3).

## Reporting a vulnerability

Please report it privately, through GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. The report reaches the repository owner (alexdimarco on GitHub). Please do not open a public issue, pull request or discussion about a vulnerability, and please allow time for a fix before you publish anything.

A useful report says what you did, what you expected, what happened instead, and which commit you tested.

If the Security tab shows no **Report a vulnerability** button, open a public issue that asks for a private contact and contains no details of the flaw.
