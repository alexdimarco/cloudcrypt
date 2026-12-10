# CloudCrypt format specification

This document is CloudCrypt's storage format specification: the exact bytes of every file in a vault folder, how a reader decodes and checks them, and what a reader does when they are wrong. It is "format 0": unstable until the owner freezes it at beta (design decision 10). Until then breaking changes are free, but each one updates this document, the golden test vectors and the independent decoder in the same change (design 6.8, 6.9). The encoders, the decoders, the golden vectors of `make vectors` and the independent second decoder are all built from this document, so a programmer who has never seen the Go code should be able to write a compatible decoder from it alone. Date: 2026-12-09. Draft 6, drafted by agents for the main Claude session, from [the design](design-alpha-architecture.md) at revision 7 with its dated notes, and from part B of addendum 4 of [the pre-code review](review-alpha-architecture-predesign.md). Draft 2 applied the findings of a review of draft 1; draft 3, those of the M1 build and its review; draft 4, those of the M1 test vectors, the independent decoder, `doctor` and their review; draft 5 adds the rules M2 builds, from [the M2 design](design-m2-tree-and-commit.md) as corrected by [its delta check](review-m2-design.md); draft 6 amends two of them, F-200 and F-202, as [the M2 tree layout](design-m2-tree-layout.md) decides (section 13). The owner has not reviewed it.

## How to read this document

- **Rules.** Every normative rule has a number, F-001 and up, and is a list item that begins with its bold number, `- **F-nnn**`; a rule number in bold anywhere else is an error of this document. One rule is one testable statement. Each rule has at least one test that cites its number on a line `Rules: F-nnn, F-nnn.` in the doc comment of a Test or Fuzz function, or a line `F-nnn <milestone> <reason>` in `ci/rules-later.txt` that names the later milestone whose work brings its test and says why. `TestRuleCoverage` in `internal/archtest` fails when a rule has neither; when a listed rule already has a test, or its line names a milestone that is not later than the one being built; when a test cites a number that is not a rule; when a citation sits in a test file that no system CI runs builds; and when a Test or Fuzz function of a package that implements this document (`internal/seal`, `internal/wire`, `internal/format`, `internal/store`, `internal/engine`, `internal/specdecoder`) cites no rule (design 11.1). Text outside a numbered rule explains; it does not add requirements. Numbers are stable: a rule added after draft 1 takes the next free number and sits where it belongs, so numbers are not always in order. A retired number is never reused; section 13 names it in a bullet that begins with the bold words "Retired numbers."
- **Words.** "Must" and "never" bind writers and readers. "Refuse" is defined in F-008. A "reader" is any code that decodes a vault file; a "writer" or "encoder" is any code that creates one. "Build level" is the format level a build reads and writes (F-026).
- **Labels.** [judgement] marks a number or choice that is this draft's estimate or opinion, open to change before the freeze. [recall] marks a platform or library fact stated from memory and not checked here. "Design 6.3" means section 6.3 of the design; "R7-4" and "RC-5" are conditions from part B of review addendum 4; "D8" and the like are the design's delta-check conditions. "M2 design 7.3" is section 7.3 of the M2 milestone design, read with the dated notes beside its text; "M2-D12" is one of its decisions (its section 14), and "M2R-3" a condition of its delta check, applied there as a dated note.
- **Byte layouts.** Tables give each field in order. "Offset" counts from the start of the structure. `u8`, `u16`, `u32` and `u64` are unsigned integers of 1, 2, 4 and 8 bytes; `i64` is a signed 8-byte integer; `varint` is defined in F-002; `bytes[n]` is n raw bytes. `||` means concatenation.
- **Decisions for review.** Choices this draft makes that the design left open, or where it departs from the design's wording, are collected in section 12. Each also has [judgement] where it appears.

## 1. Conventions

### Integers

- **F-001** Every fixed-width integer is big-endian. Unsigned unless its table says signed; a signed integer is two's complement.
- **F-002** A varint is an unsigned integer in LEB128 form: seven bits per byte, least significant group first, with the high bit (0x80) set on every byte except the last. A varint is at most 9 bytes long and its value is below 2^63.
- **F-003** A varint must be minimal: its last byte is not 0x00 unless the whole varint is the single byte 0x00. A reader refuses a non-minimal varint as malformed. (Go's `encoding/binary.Uvarint` accepts non-minimal forms [recall], so a Go reader must check this itself.)
- **F-004** A varint that is longer than 9 bytes, has a value of 2^63 or more, or runs past the end of the bytes that contain it is malformed. (Nine 7-bit groups hold 63 bits, so a varint of at most 9 bytes is always below 2^63: the 2^63 clause of F-002 and this rule never fires on its own, and a decoder needs no separate check for it.)

### Strings

- **F-005** A string is a run of bytes with no terminator; its length comes from the structure around it.

Feature names are ASCII (F-033), the device label is UTF-8 (F-107), and stored names follow F-131 to F-134. Each string field's cap in bytes is stated where the field is defined.

### Bounds and refusal

- **F-006** Before it allocates memory for, or reads, any length-prefixed value or counted list, a decoder checks the length against both the bytes that remain in the enclosing structure and the cap stated for that field. For a counted list it multiplies the count by the smallest possible entry size for this check. The cap is checked first: a length or count above its cap is too large, whatever the bytes that remain; only a length or count within its cap that is above the bytes that remain is malformed.
- **F-007** Before reading a file, a decoder checks the file's size against the cap for its type (key file F-086, pack F-098, segment F-117), and it reads at most cap + 1 bytes, so a file that grows during the read is noticed and refused as too large.
- **F-008** To "refuse" means the decoder returns a typed error of exactly one of the classes below and returns no partial result. Where a rule says that anything else is malformed, a length or count above a cap that rule or F-006 states is too large instead. A decoder that runs out of bytes inside a structure refuses it as malformed and marks the refusal as an end of input, so a reader that has not yet checked the file against its name can class it as not delivered (F-161, F-163). A file whose name does not fit its pattern can never be checked against its name, so such a refusal of it stays malformed (F-019, F-020).
  *(Note beside the original, 2026-12-09, by the main Claude session: M2 design decision M2-D31. One use of a refused segment's fields is allowed: a segment whose only refusal is an unknown must-understand item (F-036) still gives its authenticated body fields, from the writer level to the seen list, to the acceptance filter, the fork rule and the withholding check (F-234). None of its records or inline chunks is returned, so nothing of it reaches the merge.)*
- **F-159** A decoder never panics, on any input (design 11.2).
- **F-160** A decoder allocates at most a fixed small multiple, 16 [judgement], of the capped size of the structure it decodes, and never memory sized by a length or count it has not yet checked (F-006) (design 11.2). Measured on 2026-12-08: a 1 MiB record of chunk-list entries allocates about 7.9 times its size to decode; a 16 MiB segment body of 8,388,446 two-byte records decodes with 4,288 bytes allocated.
- **F-196** `doctor` keeps of each file it reads only what its report says about it, never the file's bytes, so a vault folder of many large files does not make it hold them all at once (design 11.2) [judgement].

| Error class | Meaning | What happens next |
|---|---|---|
| malformed | The bytes break a rule of this document, including a file that is not a vault file of its folder's type (F-020). | The file is not used. `doctor` lists it. |
| too large | A size or count is above its cap. | As malformed. |
| unsupported | A version, required feature or must-understand item this build does not know. | Section 2 says per case: refuse the vault, refuse the file, stop writing, or go read-only. |
| not authentic | A sealed value did not authenticate. | The file is not used. One generic error (F-009). |
| not delivered | Empty, truncated, a short read, or bytes that do not hash to the file's name. | Retried later; never an error to the person (F-018). |
| password cost refused | The key file's Argon2id numbers are out of range or below this build's floor. | Only the password slot is refused (F-076). |
| waiting | A referent (a key, a pack, a predecessor segment) has not arrived. | Retried later; never corruption (F-023). |

- **F-009** A failed authentication says nothing about its cause. The same "not authentic" error is returned whether the key, the associated data, the nonce, the ciphertext or the tag was wrong.
- **F-010** Every structure in this document has an exact end. Bytes after the last field of a structure, inside the length that contains it, make it malformed.
- **F-161** A reader classifies each file it considers in this order, and the first step that fails gives the class: (1) the size cap (F-007), "too large"; (2) only for a file whose name fits its pattern (F-018), the SHA-256 of its bytes against its name, where a mismatch, including a file under 4 bytes or a short read, is "not delivered"; (3) the common header, in this order: the magic (F-020), "malformed"; the format major (F-025); `minReader` at least 1 and at most the minor (F-029); `minReader` above the build level (F-030); then the format minor (F-027, F-028); (4) decoding and authentication by the rest of this document. So a newer file says "Update CloudCrypt" rather than "a different build", and a key file and a pack with the same common header get the same class.
- **F-162** A reader never remembers a refusal of a misnamed file (F-019) by its name. It may remember it only by the file's object id, so a misnamed file whose bytes change (for example a conflict copy that was still arriving) is read again.
- **F-177** An encoder checks every rule and cap of this document that applies to a structure before it seals any part of it, and refuses with a named error instead of writing a structure that a reader would refuse. Nothing is sealed under a new key, and no file is created, for a structure that fails.

### The vault folder and file names

- **F-011** A vault folder holds three folders: `keys/` for key files, `packs/<xx>/` for packs and `log/<xx>/` for segments, where `<xx>` is a shard folder (F-013, F-014). Readers ignore anything else in the vault folder and never delete it. A reader treats a missing `packs/` or `log/` folder as empty: a vault whose chunks are all inline has no pack, and a tool that copies folders, such as git, may drop an empty one.
- **F-012** A file's **object id** is the first 16 bytes (128 bits) of the SHA-256 of the file's exact bytes. Its written form, "hash32", is those 16 bytes as 32 lower-case hexadecimal characters.
- **F-013** A pack is named `packs/<xx>/<hash32>.ccp`, where `<xx>` is the first two characters of its hash32.
- **F-014** A segment is named `log/<xx>/<hash32>.ccj`, where `<xx>` is the first two characters of its hash32.
- **F-015** A key file is named `keys/<fileGen>-<hash32>.cck`. `<fileGen>` is the header's `fileGen` (F-051) in decimal with no leading zeros ("0" for zero). For F-018 and F-161, a key file's name fits its pattern when it is a decimal number with no leading zeros and below 2^63 (F-166), `-`, a hash32 and `.cck`, directly in `keys/`; a file whose bytes hash to its name but whose header's `fileGen` differs from the name's is misnamed (F-019).
  *(Note beside the original, 2026-12-09, by the main Claude session: M2 design decision M2-D71 (condition M2R-6). When accepting the folder writes a key file back and its correct name holds other bytes, the exact bytes go under `keys/<fileGen>-<hash32>-restored-<k>.cck` (F-226). That name does not fit this rule's pattern, so every reader reads the file by content (F-019), and `doctor` lists it as misnamed.)*
- **F-016** A writer creates every file first under a temporary name in the same folder as its final name. A temporary name begins with `.cc-tmp-`. Readers skip every name that begins with `.`; such a file is never read as a vault object.
- **F-017** A reader considers every regular file in a type's folder (all of `keys/`, every shard folder under `packs/` or `log/`) whose name does not begin with `.`. It looks for each file type only in that type's folder. A shard folder is any folder directly inside `packs/` or `log/` whose name does not begin with `.` and that is not a link; files directly inside `packs/` or `log/`, and folders below a shard folder, are not considered.
- **F-195** A reader never waits on an entry of the vault folder. It opens a folder only as a folder and a file without waiting, so a named pipe or a device found where a file or folder should be, even one swapped in after the reader looked at it, fails at once and is never read (design 11.2).
- **F-018** If a file's name fits its pattern exactly (F-013 to F-015, including the right shard folder, lower-case hex and the right extension) and the file's bytes do not hash to that name, the file is "not delivered": it may be empty, truncated or still arriving, and no reader treats it as damaged. `doctor`, which keeps no record of when a file appeared, lists every such file as "not delivered yet" (design 5.1: exit 5, waiting).
- **F-188** A device retries a file that is not delivered with back-off, and reports it only once 24 hours [judgement, design 6.6] have passed since it first saw the file, a time it keeps in its local state; until then the file is never an error to the person.
- **F-019** If a file's name does not fit its pattern (a sync client's conflict suffix, any other name, a wrong shard folder, upper-case hex, another extension, or a `fileGen` in the name that differs from the header), the reader reads it by content: its object id is the hash of its bytes, and if it decodes, it is used exactly as if it were correctly named. `doctor` lists it as misnamed.
- **F-020** A file that is shorter than 4 bytes, or whose first four bytes are not the magic of its folder's type (F-024), is malformed. For a correctly named file this step comes only after its bytes hash to its name (F-161), so a file that is still arriving is "not delivered", not malformed.
- **F-021** Several files with the same object id are one object. A reader uses any one of them. `doctor` lists the extra copies: it treats as the object the file named as its content says, or, when none is, the first in byte order of path. No reader deletes a copy.
- **F-022** No build of format 0 changes, renames or deletes an existing file in the vault folder. Writers only create new files (and remove their own temporary files). Removal of segments and packs is left to M8's garbage collection, which this draft does not define (section 11).
- **F-023** A referent that is missing (a pack named by a chunk-list entry, a key id named by a header, a predecessor segment) means "not here yet". The reader reports "waiting" and retries; it never treats a missing referent as corruption (design 6.1, principle 6).

### Finding the three folders (M2)

Decision 26 (section 12) asked whether `keys/`, `packs/` and `log/` may be links, and how their names match on a disk that ignores letter case. M2 decides it (M2 design 10.1, with its notes), so every device and `doctor` give the same answer.

- **F-198** A reader finds `keys/`, `packs/` and `log/` only as entries of the vault folder whose names are exactly `keys`, `packs` and `log`, byte for byte, and that are folders and not links (a symbolic link, a junction or another name surrogate). An entry whose name differs only in letter case, that is a link, or that has the exact name but is not a folder (a file, a named pipe, a device) is not that folder: a reader reads nothing in it or through it, and `doctor` lists it. A writer never creates a file in such an entry, and refuses to write when one stands where a folder it needs would be (F-011, F-017). Such an entry beside the exact folder is only listed: a device refuses to open the vault or to write to it, naming the entry, only when the exact folder is absent and such an entry stands in its place (M2 design 5.2 step 1; M2R-31).

## 2. Common header, versioning and refusal

Every vault file begins with the same 10 bytes.

| Offset | Size | Field | Value in this draft |
|---|---|---|---|
| 0 | 4 | magic | `CCKY` (key file), `CCPK` (pack) or `CCLG` (segment), as ASCII |
| 4 | 2 | format major, u16 | 0 |
| 6 | 2 | format minor, u16 | 1 |
| 8 | 2 | `minReader`, u16 | 1 |

- **F-024** The magic values are the ASCII bytes `CCKY` (0x43 0x43 0x4B 0x59) for a key file, `CCPK` (0x43 0x43 0x50 0x4B) for a pack and `CCLG` (0x43 0x43 0x4C 0x47) for a segment.
- **F-025** Format 0 has format major 0. A file whose format major is not 0 is refused as unsupported.
- **F-026** Within major 0, a build's **build level** equals the format minor it writes. This draft is format minor 1 [judgement: level 0 is never valid, so a zeroed header is caught]. Writers of this draft write minor 1, `minReader` 1, and in key files `minWriter` 1.
- **F-027** Before the freeze, a key file whose format minor differs from the build level is refused as unsupported, and is not decoded past its common header [judgement: design 6.8 says a build "refuses a vault of a different format minor"; this draft refuses the file, and F-164 and F-165 say what that means for the vault, so a planted file cannot stop reading].
- **F-164** Before the freeze, a build refuses the whole vault, with the message "This vault was made by a different CloudCrypt build. Update CloudCrypt or make a new vault.", when it has authenticated no key file of the vault and every key file it considers has a format minor different from its build level. It does not guess (design 6.8).
- **F-186** `doctor`, which authenticates no key file, gives F-164's message and exits 7 (design 5.1) when it considers at least one key file and every key file it considers has a format minor different from its build level, whether F-027 or F-030 refused it. Any other key file it considers (one of another format major (F-025), not delivered, malformed or unreadable) means the vault is not refused this way [judgement].
- **F-165** A device that has authenticated a key file of the vault and then finds a key file with a different format minor stops writing and keeps reading, as F-082 does. Status says "Locked: this vault has a key file from a different CloudCrypt build. Update CloudCrypt or run doctor." `doctor --accept-folder` sets the file aside (design 6.3 "Limits stated now", SC-35) [judgement].
  *(Note beside the original, 2026-12-09, by the main Claude session: M2 design decision M2-D32. Such a key file also starts the merge hold (F-220), since its key generation cannot be read and it may carry a key replacement. Data already merged stays readable, but segments under the current key that are not yet merged wait until the file is authenticated or set aside, which goes beyond "keeps reading" for new changes. A segment of another minor never does this (F-028): it cannot replace a key, and it cannot be set aside.)*
- **F-028** Before the freeze, a pack or segment whose format minor differs from the build level is refused as unsupported, and `doctor` lists it [judgement: the design refuses "a vault" of another minor; this draft refuses the file].
- **F-029** `minReader` must be at least 1 and at most the file's format minor; otherwise the file is malformed.
- **F-030** A file whose `minReader` is above the build level is refused as unsupported, with the message "Update CloudCrypt to read this vault."
- **F-031** A key file's `minWriter` (F-051) must be at least 1; otherwise the file is malformed.
- **F-189** A build whose level is below the **effective minWriter** reads the vault but writes nothing to it, and status says "Update CloudCrypt to make changes in this vault." The effective minWriter is the larger of the highest `minWriter` among the device's authenticated key files of its vault (F-171) that are not superseded (F-167), and the `level` of every merged `raise-min-writer` record (F-136).
- **F-032** Only key files carry feature lists: a **required** list and an **optional** list (F-051). A reader that does not know a required feature refuses the key file as unsupported. A reader that does not know an optional feature ignores it.
- **F-033** A feature name is 1 to 32 bytes of lower-case ASCII letters, digits and `-`. Each list holds at most 16 names, in ascending byte order, with no duplicates, and no name appears in both lists. A list of more than 16 names, or a name of more than 32 bytes, is too large (F-008); anything else that breaks this rule makes the key file malformed. A reader applies this rule before F-032, so a name in both lists is malformed even when the reader does not know it.
- **F-034** Format 0 defines one feature, `cutoff`. It is required: a key file lists `cutoff` in its required list if and only if it holds at least one `cutoff` block (F-066), and `cutoff` never appears in the optional list. No optional feature is defined.
- **F-035** Records, record fields and key-file blocks carry a **must-understand** bit: the high bit (0x80) of the record's kind byte (F-118), the field's tag byte (F-120) or the block's type byte (F-056) [judgement: design 6.5 gives the bit to record kinds only, and design 6.3 handles unknown key-file content through the required feature list; this draft adds the bit to fields and blocks, and the `cutoff` block has both].
- **F-036** A reader that meets a record kind it does not know, or a field tag it does not know inside a known record, with the must-understand bit set, does not merge that segment at all and stops writing to the vault (read-only), subject to F-185. Status says "This vault holds changes from a newer CloudCrypt. Update to keep syncing." [judgement: the design says only "goes read-only"; holding the whole segment keeps the commit all-or-nothing (design 6.5). Later segments whose versions name a held one see a missing referent, which F-023 already handles.]
  *(Note beside the original, 2026-12-09, by the main Claude session: M2 design decision M2-D31. A segment held under this rule still gives its authenticated body fields, from the writer level to the seen list, to the acceptance filter, the fork rule and the withholding check (F-234), because F-185 runs the filter before this rule; none of its records is merged.)*
- **F-037** A reader skips a record kind it does not know with the must-understand bit clear, and skips a field it does not know with the bit clear. A skipped field stays part of the record's bytes, so it is covered by the version id (F-129). The body of an unknown record kind and the value of an unknown field are opaque: the reader checks only the kind or tag byte, the minimal varint length (F-003), the record cap (F-119) and that the bytes fit inside their container, and never parses or checks them further.
- **F-038** A reader that meets a key-file block type it does not know with the must-understand bit set refuses the key file as unsupported. One with the bit clear is skipped; its bytes are still covered by the `keycheck` block (F-072).
- **F-185** F-036, F-102 (with F-228) and F-123 apply only to a segment that the acceptance filter admits: one under a key that is not retired (F-214), or one a walk of a counting run accepts (F-216). A segment the filter refuses (F-218) is inert: none of its records or seen-list entries trigger the read-only rule, a fresh device tag, or the fork and withholding checks (F-228, F-233) (design 8.5 correction, R7-21).
  *(Note beside the original, 2026-12-09, by the main Claude session: M2 design decision M2-D24 and 11.1. Until draft 5 this rule read: "F-036, F-102 and F-123 apply only to a segment that the acceptance filter admits: one under a key that no `cutoff` block of the device's authenticated, not superseded key files (F-167) retires, or one the cutoff accepts (M2, M7). A segment the cutoff refuses is inert: ..." That wording admitted a key that a `history` block lists but no block retires. The design's correction beside its 8.5 retires every key in the `history` block of an authenticated key file, failing closed, and F-214 says so, with one exception: a current key is never retired.)*

## 3. Keys, labels and associated data

### Keys

- **F-039** A **vault key** is 32 random bytes from the operating system's secure random source. Each vault key has a **key id** of 16 random bytes, not all zero, and a **key generation** number used only for display order (design 5.3).
- **F-040** HKDF in this document is HKDF-SHA256 (RFC 5869) with a 32-byte output. The info string is the ASCII bytes of the label, with no terminator. An empty salt means HKDF's default, a string of 32 zero bytes [recall: RFC 5869 section 2.2]. (An all-zero salt of up to 64 bytes derives the same key as the empty salt, since HMAC pads a short key with zero bytes [recall: RFC 2104], so no test can tell them apart.)
- **F-041** The vault key itself never seals anything. Every sealed value uses one of the derived or wrapping keys in the table below.

| Key | Secret | Salt | Info (label) | Used for | In `internal/seal` today |
|---|---|---|---|---|---|
| pack key | vault key | pack's 16-byte salt | `cc0/pack` | pack frames | yes |
| footer key | vault key | pack's 16-byte salt | `cc0/footer` | pack footer | yes |
| log key | vault key | segment's 16-byte salt | `cc0/log` | segment's sealed block | yes |
| history key | vault key | key file's 16-byte file salt | `cc0/history` | key file `history` block | yes |
| keycheck key | vault key | key file's 16-byte file salt | `cc0/keycheck` | key file `keycheck` block | yes |
| cutoff key | the vault key named by the block's sealing key id | the block's own 16-byte salt | `cc0/cutoff` | key file `cutoff` block | yes (`PurposeCutoff`) |
| chunk-id key | vault key | none (empty) | `cc0/chunkid` | chunk ids | yes |
| recovery wrapping key | the 32-byte recovery key | the recovery slot's 16-byte salt | `cc0/recovery` | recovery slot | yes (`RecoveryWrappingKey`) |
| password wrapping key | Argon2id of the password (F-043) | — | — | password slot | yes (`PasswordKey`) |
| (reserved) | vault key | file salt | `cc0/snap` | checkpoints, M8; no use in format 0 | yes |

- **F-042** The vault key a pack, segment or `cutoff` block uses is the one whose key id its header names.
- **F-187** A device that does not hold a key with the id a pack's or segment's header names treats the file as "waiting" (F-023) until a key file that holds it is unlocked.
- **F-043** The password wrapping key is Argon2id version 0x13 (RFC 9106 [recall: the RFC number, and that version 0x13 is what Go's `argon2.IDKey` implements]) with: the password bytes as the message P; the password slot's 16-byte salt as the nonce S; an empty secret K; empty associated data X; a tag length T of 32 bytes; and the key file's Argon2id numbers as memory m (in KiB), passes t and lanes p. It is used directly as the slot's key, with no HKDF step [judgement].
- **F-044** The password bytes are the UTF-8 encoding of the typed password after Unicode NFC normalisation (`names.NFC`), with nothing trimmed or added [judgement: so a password typed on macOS, Windows and Linux gives the same bytes; the design does not say]. Residual: `names.NFC` uses the Unicode tables of the Go version a build was made with, so a password holding characters assigned after the oldest table in use may normalise differently on two builds and fail on one of them; the recovery key still works.
- **F-045** A chunk id is HMAC-SHA256 of the plaintext chunk under the chunk-id key of the vault key that seals the chunk: the key named by the pack's header for a pack frame, or by the segment's header for an inline chunk. It is 32 bytes. Equal chunks have equal ids only inside one vault and under one key.

### Sealing

- **F-046** Every sealed value is XChaCha20-Poly1305 (the construction of draft-irtf-cfrg-xchacha-03, as `golang.org/x/crypto/chacha20poly1305.NewX` implements it, built on the ChaCha20-Poly1305 of RFC 8439 [recall: both references; that package's documentation cites draft 01 of the same construction, which draft 03 does not change]) with a 32-byte key and a 24-byte nonce drawn fresh from the secure random source (or, for the test vectors only, the stream of F-151) for that one seal. The sealed form is nonce (24 bytes) || ciphertext || tag (16 bytes), so a sealed value is exactly 40 bytes longer than its plaintext. Every sealed length in this document counts those 40 bytes.
- **F-047** No nonce comes from a counter, an offset or the content, and no structure in format 0 carries a nonce, counter or frame number outside the 24 bytes in front of each sealed value. Nothing relies on the order of frames (design D10): a pack frame is found by its recorded offset and bound to its chunk id by its associated data (F-048), and every other sealed value is a single seal.
- **F-048** Each sealed value authenticates exactly the associated data in this table, and nothing else:

| Sealed value | Key | Associated data (exact bytes) |
|---|---|---|
| password slot | password wrapping key | `cc0/ad/password` \|\| SHA-256(key file header) |
| recovery slot | recovery wrapping key | `cc0/ad/recovery` \|\| SHA-256(magic \|\| format major \|\| vault id \|\| key id) |
| `history` block | history key | `cc0/ad/history` \|\| SHA-256(key file header) |
| `cutoff` block | cutoff key | `cc0/ad/cutoff` \|\| the key file header's vault id \|\| sealing key id |
| `keycheck` block | keycheck key | `cc0/ad/keycheck` \|\| SHA-256(every byte of the key file before the `keycheck` block's type byte) |
| pack frame | pack key | `cc0/ad/frame` \|\| chunk id |
| pack footer | footer key | `cc0/ad/footer` \|\| SHA-256(the pack's 42-byte header) |
| segment block | log key | `cc0/ad/segment` \|\| SHA-256(the segment's 42-byte header) |

"Key file header" is the exact stored header bytes defined in F-052. In the recovery slot's row, the four fields are taken exactly as stored at offsets 0, 4, 12 and 52 of the key file (4 + 2 + 16 + 16 = 38 bytes). Labels are ASCII with no terminator. Every hash is the full 32-byte SHA-256; the vault id and key ids are 16 bytes; a chunk id is 32 bytes. The rows for the `history` block, the pack footer and the segment block bind the header's hash [judgement: the design states no associated data for these three].
- **F-049** Every associated-data value is a label followed by bindings of fixed length, and no label in the table of F-048 is a prefix of another, so sealed values of different types never have equal associated data. Sealed values of one type can have equal associated data (the same chunk stored again in another pack, or two `cutoff` blocks with the same sealing key id); they are always sealed under different keys, because each such key is derived with a fresh per-file or per-block salt. Fresh means drawn from the random source (the stream of F-151 in the vectors) for that one file, slot or block, never taken from an id, a tag or another field, so no two files, slots or blocks of a vault share a salt, except a slot or block copied byte for byte into a later key file (F-062, F-069).
- **F-050** A pack frame's associated data adds the label `cc0/ad/frame` in front of the chunk id that design 6.4 names [judgement, for uniformity with the other rows; the per-purpose key already separates frames from other values].

### The interface of `internal/seal`

These rules hold the package that does every key derivation and seal to its design (5.2: "constant-time compare"; 5.3: keys in memory), so that each of its tests checks a rule (design 11.1) [judgement, decision 25].

- **F-192** `seal.Equal` reports two byte strings equal exactly when they have the same length and the same bytes [judgement: that its time depends only on their lengths, never on where they differ, is checked by review, not by a test].
- **F-193** `seal.Key.Wipe` sets every byte of a key to zero, and does nothing to a nil key. It is best effort: Go cannot guarantee that no other copy of a key stays in memory (design 5.3).
- **F-194** Every function of `internal/seal` that takes a key or a random source refuses a nil one with a typed error (`seal.ErrNilKey`, `seal.ErrNilSource`) and never panics; `Seal` then returns no sealed value, and `ChunkID` the zero id.

### Changes this needs in `internal/seal`

`internal/seal` knew the purposes `pack`, `log`, `footer`, `snap`, `history` and `keycheck` when draft 1 was written, and `FileKey` took a vault key. Draft 1 asked for the five changes below. All five were made in M1 (draft 3 records it): the `cutoff` purpose is `seal.PurposeCutoff`; the recovery wrapping key is `seal.RecoveryWrappingKey`, which takes no purpose; the random-source seam is `seal.Source`, obtained from `seal.SystemSource` or, in tests, `seal.TestOnlySource`; the package comment in `doc.go` points at F-151 and F-152; and `Seal` takes its source as its first argument, with the comment item 5 asks for.

1. **A `cutoff` purpose.** Add `cutoff` to the closed set of purposes, giving the info string `cc0/cutoff`. The salt is the block's own 16-byte salt, not the key file's, because a `cutoff` block is copied byte for byte into later key files (F-069).
2. **A recovery wrapping key.** Add a derivation from the 32-byte recovery key and the recovery slot's 16-byte salt with the info string `cc0/recovery`, with no Argon2id (design D5, D8). Make it a function of its own that takes the recovery key, so `FileKey` (whose secret is a vault key) never accepts the `recovery` label and the recovery function never accepts a vault-key purpose [judgement].
3. **A random-source seam for test vectors** (section 9, decision 9 in section 12): every draw of randomness (nonces, salts, key ids, node ids, device tags, vault keys and recovery keys) goes through one source type; production code can obtain only the operating system's source, and a deterministic source exists only under a name that begins with `TestOnly`. Times are not drawn from this source: encoders take them as parameters (F-179).
4. **The package comment** in `internal/seal/doc.go` says the vector source "is decided later, together with docs/format-spec.md"; it would point here once the seam is chosen.
5. **The comment on `Seal`** in `internal/seal/aead.go` says its key "must be a per-file key from FileKey, never the vault key itself". The password slot is sealed under `PasswordKey`'s output (F-043) and the recovery slot under the new recovery derivation, so the comment would say the key is one of the derived or wrapping keys of F-041's table, never the vault key itself.

## 4. The key file

A key file holds the vault key wrapped twice (under the password and under the recovery key), the older keys, the cutoff of retired keys, and a check that the key is right. Files live in `keys/` and are never edited; every change writes a new file (design 6.3).

### Header

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 4 | magic `CCKY` | F-024 |
| 4 | 2 | format major, u16 | F-025 |
| 6 | 2 | format minor, u16 | F-026, F-027 |
| 8 | 2 | `minReader`, u16 | F-029, F-030 |
| 10 | 2 | `minWriter`, u16 | F-031 |
| 12 | 16 | vault id | F-053 |
| 28 | 16 | file salt | F-053 |
| 44 | 8 | `fileGen`, u64 | F-054, F-166 |
| 52 | 16 | key id | F-053 |
| 68 | 4 | key generation, u32 | display order only |
| 72 | 2 | names profile id, u16 | F-055 |
| 74 | 4 | Argon2id memory in KiB, u32 | F-075 |
| 78 | 4 | Argon2id passes, u32 | F-075 |
| 82 | 1 | Argon2id lanes, u8 | F-075 |
| 83 | 1 | required feature count, u8 | F-033 |
| 84 | … | required features: each a u8 length then that many ASCII bytes | F-033, F-034 |
| … | 1 | optional feature count, u8 | F-033 |
| … | … | optional features, same form | F-033 |

The fixed fields come first so their offsets are fixed; the feature lists end the header [judgement: the design lists the feature lists earlier; the order is free before the freeze].

- **F-051** A key file begins with the header in the table above, field by field, with no padding.
- **F-052** The **key file header** is the exact stored bytes from offset 0 to the end of the optional feature list. SHA-256 of these bytes is what the password slot and the `history` block bind (F-048), so any change to any header field makes both fail.
- **F-053** The vault id and the key id are 16 random bytes each and are not all zero. The file salt is 16 random bytes, fresh for every key file.
- **F-054** `fileGen` is 0 for the vault's first key file [judgement] and one more than the highest `fileGen` the writing device has recorded (F-081) for every later one (design 6.3, 8.3).
  *(Note beside the original, 2026-12-09, by the main Claude session: M2 design 11.1, condition M2R-35. Writing back, unchanged, the exact bytes of a key file this device authenticated, when the person accepts the folder (F-226), is not a new key file, so "one more than the highest `fileGen`" does not apply to it.)*
- **F-166** `fileGen` is below 2^63. A key file whose `fileGen` is 2^63 or more is malformed, and a writer that would need such a `fileGen` refuses with a named error instead of wrapping.
- **F-055** The names profile id is at least 1; this draft writes 1 (`names.ProfileID`). A reader accepts any value of 1 or more. When the value differs from its own, `doctor` says that names can render differently on this device; data is not affected (design 6.5).

### Blocks

After the header come blocks. Each block is framed the same way:

| Size | Field |
|---|---|
| 1 | block type, u8; high bit = must-understand |
| 4 | body length, u32 |
| n | body |

| Type byte | Block | Count | Body |
|---|---|---|---|
| 0x01 | password slot | exactly 1 | F-060 |
| 0x02 | recovery slot | exactly 1 | F-061 |
| 0x03 | `history` | exactly 1 | F-064 |
| 0x84 | `cutoff` (must-understand) | 0 to 256 | F-066 |
| 0x05 | `keycheck` | exactly 1, last | F-072 |

- **F-056** Every block is framed as a type byte, a u32 body length and the body. A body length above the bytes that remain is malformed, however large it is: blocks have no cap of their own, and the file's is F-086.
- **F-057** The blocks appear in this order: the password slot, the recovery slot, the `history` block, then zero or more `cutoff` blocks and blocks of unknown optional types in any order, then the `keycheck` block. The file ends where the `keycheck` block ends.
- **F-058** A missing required block, a second password slot, recovery slot, `history` or `keycheck` block, a block out of the order of F-057, or more than 256 `cutoff` blocks makes the key file malformed. A reader classifies a block by its type byte (F-059, F-174, then F-038) before its place (F-057), and then by its body size.
- **F-059** Type bytes 0x00 and 0x80 are invalid. Type numbers not in the table are reserved for later formats; F-038 says how a reader treats them.
- **F-174** A block type byte whose low seven bits are a known block number (1 to 5) but whose must-understand bit differs from the table (0x81, 0x82, 0x83, 0x04 or 0x85) makes the key file malformed. A type byte is known only when it equals a row of the table exactly.

### The slots

- **F-060** The password slot's body is exactly 88 bytes: a 16-byte password salt, fresh for this slot, then the sealed vault key (32 bytes of plaintext, so 72 sealed bytes), sealed under the password wrapping key with the associated data of F-048.
- **F-061** The recovery slot's body is exactly 88 bytes: a 16-byte recovery salt, then the sealed vault key (72 bytes), sealed under the recovery wrapping key with the associated data of F-048. [judgement: design 6.3 lists the recovery slot as "nonce, wrapped key". A salt of its own is needed because the slot is copied unchanged into later key files, whose file salts differ.]
- **F-062** The recovery slot binds only the immutable header fields (magic, format major, vault id, key id), not `fileGen`, `minWriter`, the file salt or the Argon2id numbers. So a password change copies the recovery slot into the new key file byte for byte and needs no recovery key (design 6.3, 8.3; Condition 11). The header fields it does not bind are checked by the `keycheck` block (F-072). A writer that copies the recovery slot checks, before sealing anything, that the vault key it wraps in the new password slot is the source file's vault key (F-063, F-177).
- **F-063** The plaintext of both slots is the 32-byte vault key whose id is the header's key id.

### The `history` block

- **F-064** The `history` block's body is one sealed value under the history key, with the associated data of F-048. Its plaintext is a u16 count (0 to 1,024 [judgement]) followed by that many 52-byte entries: key id (16 bytes), the key generation of that key, equal to the one in its own key files' headers (u32), and vault key (32 bytes).
- **F-065** History entries are in ascending order of (key generation, key id), compared as unsigned numbers and then bytewise; key ids are unique, none is all zero and none equals the header's key id. A vault's first key file has a `history` block with count 0. Each old key's id is stored beside it, so a reader maps the key id in a pack or segment header to its key without trial decryption (design 6.3, Condition 9).

### Which key files count

Design 8.5 (the R7-6 note) says: "A key id found in the `history` block of any authenticated key file is never the newest key." This draft makes that a rule, and adds one check so that a history entry with a made-up key cannot retire a real one.

- **F-167** An authenticated key file G is **superseded** when some authenticated key file of the same vault lists G's header key id in its `history` block with a vault key under which G's `keycheck` block authenticates (F-073). A superseded key file is never the newest key: it is never a source for copying `cutoff` blocks (F-190), never a party to a key fork (F-085), never raises the marks a device records (F-081), and never counts toward the effective minWriter (F-189) [judgement: the check of the entry's key against G is this draft's addition to R7-6; without it, a holder of an old key could list a newer key id with junk key bytes and make the newer key's files superseded].
- **F-171** A device records the vault id of the first key file it authenticates. From then on it ignores key files with any other vault id for unlocking and for F-081, F-082, F-085 and F-189. `doctor` shows each key file's vault id, and names the key files of another vault as foreign once it can read the device's record.

### The `cutoff` block

The `cutoff` block records key replacement's cutoff: which keys are retired, and which runs of segments sealed under them stay accepted (design 8.5 as corrected, R7-2, R7-4 to R7-7, R7-20). There is no `rekey` segment record and no key-file hash field.

| Body offset | Size | Field |
|---|---|---|
| 0 | 16 | sealing key id |
| 16 | 16 | block salt |
| 32 | rest | sealed plaintext, under the cutoff key with the associated data of F-048 |

Plaintext:

| Size | Field |
|---|---|
| 2 | retired key count, u16 (1 to 1,024 [judgement]) |
| 16 each | retired key ids |
| 4 | run count, u32 (0 to 16,384 [judgement]) |
| 60 each | runs: device tag (16), segment count in the run (u32), newest sequence number (u64), SHA-256 of the newest segment's exact bytes (32) |

- **F-066** A `cutoff` block's body is the sealing key id, a 16-byte block salt and the sealed plaintext, as in the tables above. The cutoff key is derived from the vault key named by the sealing key id, the block salt and the label `cc0/cutoff`.
- **F-067** The sealing key id is the header's key id or a key id in the same file's `history` block. Any other value makes the key file malformed.
- **F-068** In the plaintext, retired key ids are unique, in ascending byte order, not all zero, and none equals the header's key id. Runs are in ascending order of (device tag, newest sequence number) with no two equal. In each run the device tag is not all zero (F-102), the segment count is at least 1, and the newest sequence number is at least the segment count, since the run's oldest segment has sequence number newest − count + 1 ≥ 1.
- **F-168** In a `cutoff` block, no retired key id equals the block's sealing key id, every retired key id is in the same file's `history` block, and no retired key has a higher key generation than the sealing key (the header's key generation when the sealing key is the header's key, otherwise its `history` entry's). Anything else makes the key file malformed [judgement: equal generations are allowed because the block that retires a key fork's losing key (F-071) can be sealed under the winning key of the same generation].
- **F-169** The `cutoff` blocks of one key file are in strictly ascending order of the SHA-256 of their bodies, so no two are byte-equal. Anything else makes the key file malformed [judgement].
- **F-069** A key file that a device writes after earlier key files (a password change, a recovery-key change or a key replacement) copies into itself, byte for byte and without re-sealing it, every distinct `cutoff` block of its **sources** (F-190). Byte-equal blocks are copied once (design 6.3, R7-5, R7-7).
- **F-190** A key file's sources (F-069) are every authenticated key file of the device's vault (F-171) that is not superseded (F-167) and whose header key id is the device's **current key** (the key of those files; both keys during an unresolved key fork), and, for a key file that chains a key fork's losing key (F-071), also every such file of that losing key.
- **F-170** Before it copies a block, the writer opens it again under the key the new file names for the block's sealing key id, with the new file's vault id in the associated data, and checks that reading against F-067, F-068 and F-168 as they will apply in the new file. It never relies on a reading it already holds, which a caller could have changed. A block that fails refuses the write with a named error.
- **F-070** A key replacement writes one new `cutoff` block sealed under the new key. Its retired key ids are the key being replaced and every key in the replaced file's `history` block that no `cutoff` block of that file already retires. Its runs are one entry per run of segments the replacing device has merged under any of those keys: a forked tag, or a tag with a gap, gets one entry per run (design 8.5 correction, R7-2, R7-3). A key replacement draws a new recovery key, shows it, and seals the new vault key under it in the new key file's recovery slot [judgement]: no device keeps an older recovery key to seal it under.
- **F-071** A key file that chains a key fork's losing key into its `history` block also writes a `cutoff` block retiring that key, with one run entry per run the writing device has merged under it, so data written under the losing key stays readable (design 8.5 follow-up, R7-7, R7-18).

How readers use the cutoff (which segments under a retired key are merged, refused or waiting, the hold while a newer key file is unread, and the reversal rows) is merge behaviour, left to M2 and M7 (section 11). This document fixes only the bytes, F-080, F-167 and F-185.
*(Note beside the original, 2026-12-09, by the main Claude session: M2 design 11.1. Draft 5 adds the reader side that M2 builds: F-212 to F-215 and F-220 to F-226 below, and F-216 to F-219, F-234 and F-235 in section 6. The writer side (choosing runs, chaining a fork's losing key, F-070, F-071, F-190) stays M7's.)*

### The `keycheck` block

- **F-072** The `keycheck` block's body is one sealed value under the keycheck key. Its associated data binds the SHA-256 of every byte of the key file before the `keycheck` block's type byte: the header, both slots, the `history` block, every `cutoff` block and every skipped optional block (F-048). Its plaintext is exactly 32 bytes: the vault id followed by the key id, equal to the header's. [judgement: design 6.3 binds the keycheck to the header only. Binding every earlier byte stops anyone from adding, removing or swapping a `cutoff` block in a copy of a key file, which a header-only binding would allow, since a file's name is public.]
- **F-073** A key file is **authenticated** when its `keycheck` block opens under a key derived from the vault key it names and its plaintext equals the header's vault id and key id.

### Decoding order

- **F-074** A reader decodes a key file in this order and does no key derivation before step 4: (1) check the file size (F-086); (2) parse the common header in the order of F-161, then the rest of the header and the feature lists, and apply F-025 to F-034 and F-166; (3) parse the block framing and apply F-056 to F-059, F-174, F-169 and every body size that needs no key: F-060, F-061, F-072's, and the smallest and largest possible `history` and `cutoff` bodies; (4) only then derive any key. The key-file fuzz target covers steps 1 to 3 without deriving a password key (design 11.2, RC-6).
- **F-075** The Argon2id numbers are range-checked before any Argon2id work or allocation, by the rules of `seal.Floor.Check`: lanes 1 to 16; memory at most 1 GiB (1,048,576 KiB) and at least 8 KiB per lane; passes at most 10; and memory and passes at or above this build's floor, which is 256 MiB (262,144 KiB) and 3 passes in production (design 6.2 revision 6 note, D2).
- **F-076** Numbers that fail F-075 refuse **only the password slot**, before any Argon2id work. The rest of the file is still decoded, and its recovery slot can still be opened with the recovery key (design D8 as corrected, RC-1). `doctor` lists the file with the reason "below this version's minimum password-hashing cost" or "password-hashing numbers out of range", as a note: the refusal alone needs no attention, since a key file left below a raised floor stays in the folder for good (F-022).
- **F-077** To unlock with a password, a reader tries key files in descending `fileGen` order and, among files of an equal `fileGen`, in ascending order of object id (F-012), trying the files that hold one object (F-021) once. It tries at most 8 files and at most 4 distinct sets of Argon2id numbers per attempt; files whose password slot F-076 refused, and files F-027 refused, do not count toward either cap. Files beyond the caps are listed by `doctor` and not tried (design 6.2, Condition 15, D8). Residual [judgement]: anyone who can write to `keys/` can plant up to 8 files with higher `fileGen`s and in-range but costly Argon2id numbers (up to 1 GiB and 10 passes, in 4 distinct sets), so each password attempt costs up to 8 costly derivations and the real file is never tried. The recovery key still works. Trying first the files whose `fileGen` is at most the device's recorded `fileGen` + 1 (F-081), when it has one, would narrow this; this draft does not require it.
- **F-078** A password that opens no tried password slot gives one generic error, the same whichever files were tried and however each failed (design 8.2, SC-26).
- **F-079** To unlock with a recovery key, a reader checks the key's form and fingerprint (section 8, F-181) first, then derives the recovery wrapping key and opens the recovery slot. A device that already holds a vault key with the header's key id skips both slots and opens the `keycheck` block directly.
- **F-080** After the `keycheck` block authenticates, the reader opens the `history` block and every `cutoff` block. If any of them fails to open or breaks a rule of this section, the whole key file is refused as malformed, though its `keycheck` authenticated.

### What a device records

- **F-081** A device records the highest `fileGen` and the highest key generation it has seen only from key files of its vault (F-171) that it has authenticated (F-073) and that are not superseded (F-167). A number read from a header is never stored before that file's `keycheck` authenticates (design 6.3, Condition 7).
- **F-082** A key file with a higher `fileGen` than the device has recorded, which the device cannot authenticate, is not recorded. The device shows "Locked: new vault key, enter password" and stops writing; reading continues (design 6.3). `doctor --accept-folder` sets it aside (SC-35).
- **F-083** A key file whose password slot F-076 refused stays open to the recovery key (F-079); once the recovery key authenticates it, F-081 applies to it like any other (RC-2).
- **F-191** When a key file of F-082 had its password slot refused by F-076, the device shows "Locked: a key file uses weaker password settings than this CloudCrypt allows; run doctor" instead of F-082's text, and offers the recovery key (design D8 re-check, RC-4).
- **F-084** Creating a vault refuses a vault folder whose `keys/` folder already holds any file a reader would consider (F-017). Files whose names begin with `.`, such as `.DS_Store`, do not count. Creating a vault's first key file is create-only (design 6.3; F-154).
  *(Note beside the original, 2026-12-09, by the main Claude session: M2 design 1.3 and 11.3, which move this rule's test to M2's engine (`Create`). Until draft 5 the rule began "Setup refuses a vault folder whose `keys/` folder already holds any file a reader would consider (F-017), and offers to join instead." The offer to join is the setup command's text (M4), not a property of the format that a test of the engine can check, so it is now a sentence of explanation and not part of the rule.)*

The setup command then offers to join the vault instead (design 5.1).

- **F-085** When two authenticated key files of the device's vault, neither superseded (F-167), are of different keys with the same key generation (a key fork), the **winner** is the file with the highest `fileGen`; ties are broken by the larger full SHA-256 of the file's bytes, compared bytewise as unsigned numbers. Every device that holds both files derives the same winner (design 8.5).

### The keys a device holds (M2)

The rules of this subsection and the next two, with "The acceptance filter (M2)" in section 6, restate the reader side of key replacement: design 8.5 as corrected, conditions R7-1 to R7-22, as the M2 design builds it (its section 7). M7's design restates the writer side. The rule text of F-213 to F-220 and F-224 waits for the owner's answer to the M2 design's question 3 (its 13.2) and changes with it (M2R-16). What a device keeps about key files (an entry per authenticated key file, the marks of F-081, the superseded and retired key ids, the recorded `cutoff` blocks, the set-aside list and the hold) and its copies of the key files it authenticated are device-local state (M2 design 6.2), not vault format.

- **F-212** In each refresh, a device lists `keys/` in full and processes every key file in it (F-213 to F-215, F-220, F-221, F-223, F-224), recording the merge hold in its local state, before it lists, reads or merges any segment, so a segment first listed in the same refresh as a newer key file is judged with that key file known (R7-4; M2 design 5.3 step 1).
- **F-213** A key id X is **superseded** for a device once an authenticated, not superseded key file of its vault lists X in its `history` block with a key under which a key file of X authenticates (F-167), or with a key equal, compared in constant time (F-192), to the key the device holds for X from a key file of X it authenticated itself [judgement]; the device records it and never drops it, even after that key file leaves the folder. Its **current keys** are the header key ids of its authenticated key files of its vault (F-171) that are not superseded, whether each file is still in the folder or only recorded; during an unresolved key fork there are two (F-085). An unlocker (a password, a recovery key or a stored vault key) that opens no key file present is also tried on the device's stored copies of the key files of its current keys that are no longer in the folder as files it can read; one that opens only such a copy opens the vault in the state of F-223 and never makes a new key current (M2 design 5.2 step 4; M2R-33). An unlocker that opens only key files of a superseded key, or a stored key that opens no key file present and none of those stored copies, is refused, so a device never goes back to an older key (M2 design 7.2, 5.2 step 4; M2-D22, M2-D68).
- **F-214** A device's **retired keys** are every key id in the `history` block, or in the retired list of a `cutoff` block, of an authenticated, not superseded key file of its vault, and every key id it has recorded as retired, except its current keys (F-213): a current key is never retired. The device records retirements only from key files of its current keys, and never drops one, not even when the person accepts the folder (F-226) (design 8.5 correction, R7-5; M2-D24).
- **F-215** A `cutoff` block **counts** while an authenticated, not superseded key file of a current key carries it, the blocks that file copied forward included (F-069, F-190), whether the file is still in the folder or only recorded (R7-6). A block recorded from a key file whose key later became superseded keeps its retirements (F-214), but counts only while a counting file carries a block with the same body hash, and a block carried only by key files of a key that is not current never counts. A block first recorded while the merge hold is on (F-220) does not count until the hold ends, and is then judged again by this rule (M2R-14). The **counting runs** are the runs of the counting blocks (M2-D25).
- **F-221** A device's **current key generation** is the smallest key generation among its authenticated, not superseded key files of its current keys [judgement: the smallest, so an extra file of the current key that claims a huge generation cannot hide a real newer key] (design 5.2, Condition 7; M2-D23).

### Locked, the merge hold and an older vault (M2)

- **F-220** A device starts the **merge hold** in a refresh, after `keys/` and before any segment (F-212), when it finds a key file of its vault, not set aside (F-225), that it cannot authenticate and whose unverified key generation is above its current key generation (F-221); a correctly named key file not delivered yet (F-018) whose name's `fileGen` is above its recorded mark (F-081) [judgement]; or a key file of another format minor (F-027) [judgement]. These files are the hold's **triggers**; the device records them, with the start time, before it merges anything in that refresh (R7-4, R7-10, RC-4; M2-D32, M2-D64). While the hold lasts, the device merges no segment under a current key that is not in its seen set (F-222), whenever it arrived, and holds any segment under a retired key that is not in its seen set and that only a `cutoff` block first recorded during the hold would accept (F-215; M2R-14); other segments under retired keys go through the filter (F-216 to F-219). The hold ends when every trigger is authenticated or set aside (F-225, F-226), or, for a trigger recorded while not delivered, once the file, read whole, would not start the hold (M2R-36). A trigger set aside while absent from the folder can start the hold again once its file arrives whole, as F-225 says (M2R-7) (design 8.5 correction; M2-D57).
- **F-223** A device writes nothing to the vault folder, and says "An older vault is being served", while the highest `fileGen` or the highest key generation among the authenticated, not superseded key files of its vault present in `keys/` is below the mark it recorded (F-081). A correctly named key file that is listed but not delivered counts as present for 24 hours [judgement] after the device first saw it, and as missing after that, so bytes left at the newest key file's name cannot hide a rollback for good (M2-D64). An unlocker that opens only a stored copy of a current key's key file that left the folder (F-213) opens the vault in this state, reading but writing nothing, rather than being refused; when that copy is of a key file still listed but not delivered, the 24 hours above come first (M2 design 5.2 step 4; M2R-33). The state ends when a key file that reaches the mark is present again, or when the person accepts the folder (F-226) (design 5.6 step 2, T7; M2 design 7.1, M2R-33).
- **F-224** Besides F-082, a device stops writing, and keeps reading, while a key file of its vault that is not set aside (F-225) and that it cannot authenticate has an unverified key generation above its current key generation (F-221), and for as long as the merge hold lasts (F-220), whether or not its triggers are still in the folder (design 5.2, 8.5; Condition 7; M2-D23, M2-D57). While every open trigger is a key file still arriving, the reason shown asks for no password (M2R-21).

### Setting aside and accepting the folder (M2)

- **F-225** A key file is **set aside** when the person tells the device to ignore it, by accepting the folder (F-226). A set-aside file starts no Locked state (F-082, F-165, F-191, F-224), no merge hold (F-220) and no waiting (F-217), and does not count for the older-vault check (F-223); unlocking still tries it, and one that authenticates leaves the list (design 7.5, addendum 2). An entry names the file by its SHA-256, except one for a hold trigger that was not in the folder or never finished arriving when it was set aside: that entry names the object id the file's name or the hold record gives, with the SHA-256 when the hold record has it, and is flagged "absent when set aside". Such an entry lapses when a file with that object id or SHA-256 is next delivered whole; that file is then judged as newly seen, so it can start the hold and Locked again (M2R-7).
- **F-226** Accepting the folder (`doctor --accept-folder`) needs a fresh unlock with the password or the recovery key, never a stored key, and changes nothing when the folder holds a different vault (F-222; M2R-26), when the unlocker opens no key file of a current key, present or stored (F-213), or when, with what the device keeps about key files to be rebuilt because both copies of it are damaged or because it is missing while the device's own list of its state files names it (M2 design 6.1, 7.7 step 1; M2R-25), a key file the device stored, which the unlocker cannot open, has a higher key generation than every key file the unlocker opens (M2R-5). Otherwise, in this order, the device: writes back, from its stored copies, the exact bytes of the newest authenticated key file of each current key that has left the folder or counts as missing (F-223), with `PutNew` at its name, or, when that name holds other bytes, under `keys/<fileGen>-<hash32>-restored-<k>.cck` for k from 1 to 16, the first name `PutNew` accepts, and stops, changing nothing else, if none is accepted (M2-D55, M2-D71); sets aside every key file of the vault that it cannot authenticate and that would Lock, hold or make segments wait (F-217), and every hold trigger that is not in the folder or never finished arriving (F-225); stops counting toward its marks (F-081) every recorded key file that is gone from the folder, until a file with its SHA-256 is back; keeps the list of versions that leave the view, its own first, until the caller confirms each (M2-D47, M2R-9); resets its seen set to the accepted segments present, keeping the chain fields of those it drops for walks (F-216; M2R-8); and rebuilds what it can of damaged local state, saying what is lost. It keeps every retirement, superseded key and recorded `cutoff` block, and afterwards seals only under a current key that an authenticated key file present in the folder holds, never making a retired or superseded key current (design 7.5, R7-5; M2-D43).

### Caps

- **F-086** A key file is at most 4 MiB (4,194,304 bytes) [judgement: 256 `cutoff` blocks of 1,024 retired ids or about 16,000 runs could exceed it; a writer that would exceed it refuses by F-177 until M7 decides how cutoffs are compacted].

## 5. Packs

A pack holds many encrypted chunks of file content, then an encrypted index of them (design 6.4).

| Part | Size | Content |
|---|---|---|
| header | 42 | magic `CCPK`, format major (u16), format minor (u16), `minReader` (u16), key id (16), pack salt (16) |
| frames | Σ (plain length + 40) | one sealed frame per chunk, back to back |
| footer | n | the sealed footer index |
| trailer | 4 | n, the footer's sealed length, u32 |

- **F-087** A pack begins with the 42-byte header above: the common 10 bytes (section 2), the 16-byte key id of the vault key that seals it, and a 16-byte pack salt, random and fresh for every pack.
- **F-088** Frames start at offset 42 and follow each other with no gap. Each frame is the sealed plaintext chunk under the pack key, with the associated data `cc0/ad/frame` || chunk id (F-048).
- **F-089** The sealed footer starts right after the last frame. The trailer is the last 4 bytes of the file and holds the footer's sealed length. The file's length is 42 + the sum of the frames' sealed lengths + the footer's sealed length + 4; any other length is malformed.
- **F-090** The footer's plaintext is a u32 count (1 to 65,536 [judgement]) then that many 48-byte entries: chunk id (32 bytes), offset (u64), sealed length (u32), plain length (u32). The footer is sealed under the footer key with the associated data `cc0/ad/footer` || SHA-256 of the 42-byte header.
- **F-091** Footer entries are in ascending order of offset. The first entry's offset is 42; each next offset is the previous offset plus the previous sealed length; each sealed length is the plain length + 40. Chunk ids in one pack are unique.
- **F-092** A chunk's plain length is 1 to 16 MiB (16,777,216 bytes) [judgement: the chunker's maximum is provisionally 4 MiB (F-158); the cap leaves room for the measurement M1 owes]. A pack holds at least one chunk.
- **F-093** The only bytes of a pack outside sealed values are its 42-byte header and its 4-byte trailer, so frame boundaries appear only in the sealed footer and in sealed records.
- **F-094** A reader reads a chunk from a pack by the offset and sealed length in the chunk-list entry (F-126); it does not need the footer. The footer is for verification, dedup and recovery.
- **F-163** A reader that reads a chunk by offset (F-094) from a pack whose bytes it has not checked against the pack's name classes a short read, or a frame that does not authenticate, as "not delivered". A frame shorter than the sealed length its chunk-list entry states is a short read. Once the pack's bytes hash to its name, the same failure refuses that chunk as F-095 does.
- **F-095** After opening a chunk, the reader recomputes its chunk id (F-045) and compares it with the one it expected. A mismatch refuses that chunk as malformed (design 6.4, review strength 15). Such a refusal makes only the content of the versions that name that chunk unreadable; it never makes the segment that names it malformed.
- **F-096** A writer reuses a chunk already in a pack only if all of these hold: the pack is present and its bytes hash to the pack id the entry names; its footer authenticates; the footer lists that chunk id with the same offset, sealed length and plain length; and the pack's key id is the key under which the writer computed the chunk id. Otherwise the writer stores the chunk again (verified dedup, design 6.4).
- **F-097** A writer closes a pack before it would pass the size cap of F-098 or the 65,536-entry footer cap of F-090.
- **F-098** A pack is at most 32 MiB (33,554,432 bytes) (design 6.4).

Writers aim for about 16 MiB per pack [judgement, design 6.4]; this is a target, not a rule.

## 6. Segments

A segment is one whole commit from one device: all of it is merged or none of it is (design 6.5). It holds one sealed block.

### Layout

| Part | Size | Content |
|---|---|---|
| header | 42 | magic `CCLG`, format major (u16), format minor (u16), `minReader` (u16), key id (16), segment salt (16) |
| sealed block | rest of the file | the segment body, sealed under the log key with the associated data `cc0/ad/segment` \|\| SHA-256 of the 42-byte header |

The segment body (the plaintext of the sealed block):

| Body offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 2 | writer format level, u16 | F-101 |
| 2 | 16 | device tag | F-102 |
| 18 | 8 | sequence number, u64 | F-103 |
| 26 | 32 | previous-segment hash | F-104 |
| 58 | 8 | time, i64, nanoseconds since 1970-01-01T00:00:00Z | F-106 |
| 66 | 1 | device label length, u8 | F-107 |
| 67 | L | device label, UTF-8 | F-107 |
| … | 2 | seen-list count, u16 | F-108 |
| … | 24 each | seen-list entries: device tag (16), sequence number (u64) | F-108 |
| … | 2 | inline chunk count, u16 | F-110 |
| … | each | inline chunks: chunk id (32), plain length (u32), that many plaintext bytes | F-110 |
| … | rest | records, one after another, to the end of the body | F-115 |

- **F-099** A segment begins with the 42-byte header above, with a 16-byte segment salt that is random and fresh for every segment. The rest of the file is one sealed value, sealed as in the table.
- **F-100** The only bytes of a segment outside its sealed block are its 42-byte header, which holds no device tag, sequence number or other field that identifies the writing device (design 6.5).
- **F-101** The writer format level is the build level of the writer (F-026), at least 1 and at most the segment header's format minor. It lets a reader tell which `minWriter` a segment was written under (Condition 11).
- **F-102** The device tag is 16 random bytes, not all zero. When a device adopts a fresh tag is F-228's rule, subject to F-185.
  *(Note beside the original, 2026-12-09, by the main Claude session: M2 design decision M2-D16, with condition M2R-59. Until draft 5 the second sentence read: "A device adopts a fresh tag when it finds a segment of its own tag that it did not write, with its next sequence number or more (design 6.6), subject to F-185." Two clones of one disk image that each write the same next number before seeing the other never meet that test, since each then sees the other's number below its own next one, so one tag would carry two chains for good. F-228 adopts a fresh tag on an admitted segment of the device's tag that it did not seal, at any sequence number.)*
- **F-103** Sequence numbers of one device tag start at 1 and go up by 1 with each segment. A segment whose sequence number is 0 is malformed.
- **F-104** The previous-segment hash is the full 32-byte SHA-256 of the exact bytes of the same device tag's previous segment file, and 32 zero bytes when the sequence number is 1. A segment whose sequence number is 1 with a non-zero hash, or above 1 with an all-zero hash, is malformed (design 6.5 revision 7 note, kept by the 7a correction).
- **F-105** A reader does not need a segment's predecessor to decode it. Walking the chain back by previous-segment hashes is part of the cutoff rule (M2, M7), where a predecessor that has not arrived means "waiting" (F-023).
- **F-106** The time is the time the writer gives the encoder (F-179) when it seals the segment, normally its clock, as signed nanoseconds since the Unix epoch in UTC, ignoring leap seconds. It is for display; merge order uses each record's written time (F-128).
- **F-107** The device label is 0 to 64 bytes [judgement]. Writers write valid UTF-8, and an encoder refuses a label that is not (F-177). A reader that finds invalid UTF-8 shows each invalid byte as U+FFFD and still merges the segment; the label is display only, and it passes the one sanitiser of design 7.6 before it is shown.
- **F-108** The seen list holds at most 1,024 entries [judgement], in ascending byte order of device tag, with no tag twice, no tag all zero (F-102) and not the writer's own tag. Each entry's sequence number is at least 1.
- **F-197** A writer puts in each seen-list entry the newest segment of that tag it had merged (design 6.6). No reader can check this from the bytes.
- **F-109** A writer writes a commit's new chunks inline when they total at most 1 MiB of plain bytes [judgement, design 6.4] and number at most 4,096 (F-110); otherwise it writes them to packs. (This is the commit path's choice, M2's; M1's encoder enforces only F-110's caps.)
- **F-110** The inline chunk table holds at most 4,096 entries [judgement]. Each plain length is 1 to 1 MiB, and the sum of all plain lengths in one segment is at most 1 MiB (1,048,576 bytes). Chunk ids in one table are unique.
- **F-111** After opening a segment, the reader recomputes the chunk id of every inline chunk under the chunk-id key of the segment's key (F-045). A mismatch makes the segment malformed.
- **F-113** A writer never writes an inline chunk that no chunk-list entry of location 0x02 in the same segment names; an encoder refuses one (F-177). A reader does not refuse a segment that breaks this; `doctor` reports it.
- **F-114** A writer reuses an inline chunk of another segment only if that segment is present, its bytes hash to the segment id the entry names, it authenticates, and its inline table holds that chunk id with the same plain length, under the key the writer computed the chunk id with (verified dedup, as F-096).
- **F-115** The records fill the rest of the body; a segment holds at least one record. A record that runs past the end of the body makes the segment malformed, unless its length is above the cap of F-119, which is checked first and is too large (F-006).
- **F-116** A segment is all or nothing. If any part of it is malformed, too large or not authentic, the reader merges none of its records, and `doctor` lists it.
- **F-117** A segment file is at most 16 MiB + 42 bytes: the sealed block is at most 16 MiB (16,777,216 bytes) (design 6.4).

An inline chunk is sealed once, by the segment's own seal; it has no frame and no nonce of its own. (This was F-112 in draft 1; it describes the layout and is no longer a numbered rule.) A commit too large for one segment (F-117) is not yet defined: M2 decides how it is split (section 11), and until then an encoder refuses it by F-177.
*(Note beside the original, 2026-12-09, by the main Claude session: M2 design decision M2-D15. M2 decides that a commit is never split across segments: one commit is one segment, and a batch too large for one is refused before anything is written, so the caller splits it into smaller commits (F-232).)*

### The acceptance filter (M2)

A segment under a current key (F-213) is admitted unless the merge hold holds it (F-220); a segment under a key the device does not hold waits for it (F-187); a segment under a retired key (F-214) is accepted, waiting or refused by the rules below, which run before F-036, F-102 and F-123 (F-185). Like the rules of section 4's "The keys a device holds (M2)", they wait for the owner's answer to the M2 design's question 3.

- **F-216** For each counting run (F-215), with device tag t, count c, newest sequence number n and newest SHA-256 H, a device **walks** back from the segment whose SHA-256 is H: at step i, from 0 to c − 1, the segment must carry tag t, sequence number n − i and a key id that the run's block retires, and is then accepted by the run; otherwise the walk stops there, the run is reported as inconsistent [judgement], and it accepts nothing below. While i + 1 < c, the walk goes on to the segment whose SHA-256 is that segment's previous-segment hash (F-104). A segment counts for a walk when it is delivered, or recorded with its tag, sequence number, previous-segment hash and key id in the device's seen set (F-222) or refused record (F-218), fields it authenticated when it read the segment (M2R-8); when the walk needs a segment that is neither, the part of the run below it waits (F-217). A recorded segment that a walk accepts, but whose file is absent, is not merged again until its file returns (design 8.5 correction; M2-D26).
- **F-217** A segment under a retired key **waits**, and is not merged, when a walk of a counting run of its tag stopped at a segment it needed (F-216) and its sequence number lies in that run's range below the gap; and while the device sees a key file of its vault, not set aside (F-225), of its current key generation (F-221), that it cannot authenticate, or a delivered segment under the key id of such a file (R7-3, R7-18; M2-D27). The device keeps the time each such wait began and reports it after 24 hours [judgement, design 6.6], with accepting the folder as the next step when an unreadable key file causes it (M2R-30).
- **F-218** A segment under a retired key that no walk accepts (F-216) and that does not wait (F-217) is **refused**: it is not merged, it is not in the seen set (F-222), it stays in the folder (F-022), and `doctor` lists it. Before anything else changes, the device records its object id, SHA-256, key id, device tag, sequence number, previous-segment hash, label and time as written, and whether this device sealed it (F-228); and for each of its versions, the node id, kind and base ids, the chunk ids and plain lengths of each `put` this device did not seal, and the exact bytes of each of this device's own `delete`, `discard` and `raise-min-writer` records. These facts survive the segment's later removal from the folder (design 8.5 correction, R7-21, R7-22; M2-D29).
- **F-219** A device judges every segment under a retired key again whenever its keys, retirements, counting runs or the conditions of F-217 change, or a walk finds a segment it was missing. A refused segment can become waiting and then accepted, keeping its facts (F-218) until it is accepted, and is merged once accepted. A merged segment that is now refused or waiting records its facts first, then leaves the seen set without counting as missing (F-222) and leaves the tree, and merges again if a walk later accepts it (design 8.5, "The other order"; M2-D28, M2R-13).
- **F-234** When a segment's only refusal is an unknown must-understand item (F-036), so that its seal authenticated and every other part decoded, a reader may use its body fields from the writer level to the seen list (F-101 to F-108) for the acceptance filter (F-216), the fork rule (F-228) and the withholding check (F-233), and merges none of its records or inline chunks; a segment refused for any other reason gives no field (M2 design 5.5.1; M2-D31).
- **F-235** An entry of location 0x03 (F-176) resolves in a segment that the acceptance filter refused (F-218) as in any other segment: such a segment is present, hashes to its id, and authenticated and decoded fully, and the accepted record names both that segment and the chunk by ids that bind their bytes (F-012, F-045), so nothing the refused segment holds can change what the accepted record reads (M2 design 5.7; M2-D30).

### The seen set, report-only and withholding (M2)

- **F-222** A device keeps a **seen set** of the segments it merged: for each, its object id, SHA-256, size, the name it read it under, device tag, sequence number, previous-segment hash and key id, keyed by object id, never by name; with the vault id it is the device's **vault-folder sentinel** (design 6.6, Condition 1; M2-D17). At every open and refresh, a seen segment is present when a file at its correct name or at its recorded name has its recorded size, or a file is identified with its object id (F-019, F-021). When a seen segment is missing, or when no key file present carries the recorded vault id while one carries another (M2R-26), the device turns **report-only** at once: it writes nothing to the vault folder, and says what changed. A seen segment that is present but not delivered (F-018) turns it report-only only after 24 hours [judgement; this grace waits for the owner's answer to the M2 design's question 5, and without it the device turns report-only at once]. Report-only lasts while either cause holds, or until the person accepts the folder (F-226), which a folder holding another vault refuses. A refused segment is not in the seen set, so its disappearance changes nothing (F-218), and a merged segment that becomes refused or waiting leaves the set without counting as missing (F-219) (M2-D18).
- **F-233** For each device tag, a device keeps the highest sequence number that the seen lists of its merged segments name. While no delivered segment of that tag reaches it (one merged, one waiting, one held under F-036 or by the merge hold (F-220, F-234), or one refused after this device merged it or after a merged segment of that tag named its SHA-256 as previous-segment hash, M2R-45), the missing segments are "waiting for the provider", reported after 24 hours [judgement]. This is warn-only: it never turns the device report-only, since the device never saw those segments (design 6.6, C7; M2-D33). Seen lists of segments that are not merged never count (F-185).

### Commits (M2)

A commit is a batch of changes that a device writes as new files in the vault folder (M2 design section 4). A reader cannot check most of these rules from the bytes; the engine's tests check them.

- **F-227** A writer writes every pack that a commit's records name before the commit's segment, and before it writes the segment it lists each such pack's shard folder and finds the pack there at its name and its full size; until then it writes no segment (design 5.6; M2 design 4.9).
- **F-228** Before a writer writes a segment, it records in its local state, on disk, the segment's SHA-256, object id, device tag, sequence number and key id as pending, with each record's version id, node id and kind and the exact bytes of each `delete`, `discard` and `raise-min-writer` record; it marks the segment published once the segment is in the folder, and after a `PutNew` error other than a name already taken, only once a listing finds a file with that object id (R7-1; M2-D60, M2R-23). A segment so recorded is **own**, whatever tag it carries. Its next sequence number for a tag is one more than its last published own segment of that tag, own refused segments included, never taken from the seen set; only a pending segment that never reached the folder gives its number up again (F-103) [judgement]. Before its next segment, a device adopts a fresh device tag, with sequence number 1 and an all-zero previous-segment hash (F-102, F-104), when it finds an admitted segment (F-185) of its current tag whose SHA-256 is not among its own segments, at any sequence number (design 6.6; M2-D16), or when its record of own segments is lost [judgement]; the old tag's own segments stay recorded.
- **F-229** A writer, after refreshing and before it writes anything, compares, for each node that its batch changes (each change's own node, never its parent), other than nodes it creates, the node's heads (F-201), delete heads included, each with whether an applied discard names it (F-203), in the refreshed view and in the view the batch was planned from. If any differs, it writes nothing, and the caller plans again (design 5.2, C2; M2-D13).
- **F-230** When a writer writes a version based on a member of a group (F-204) of the planned view, it ends the group's other members too: a `put` or `delete` names them in its base, up to the 256 ids a base holds; a `move`, which holds one base, is written with one `discard` of each other member in the same segment; and a `discard` of a member of a group is written as one discard of each member (M2R-3). Every `put` or `delete` a writer writes also names in its base the node's heads that an applied discard names in the planned view, within the 256 ids [judgement, M2R-22]. A new version of a folder ends the folder's other live heads the same way [judgement, M2R-28]. When a node has a kept head in the refreshed view and the discards a batch makes of it name every kept head, the writer writes in their place one `delete` whose base names every head of the node, up to the 256 ids a base holds (M2R-4) (design 7.1; M2-D12).
- **F-231** A device seals at most one segment every 5 seconds [judgement, design 6.4], measured on its monotonic clock: a commit asked for sooner waits, and one cancelled while it waits writes nothing (M2-D14).
- **F-232** One commit is one segment, written whole or not at all: if any change of a batch fails, no segment is written (design 6.5). Before it reads any file's content, a writer estimates the segment body at its worst case: the record of each change of the batch, a file's with its size divided by the chunker's minimum chunk size, plus one, chunk-list entries of the largest entry size, but at most the record cap (F-119); for a `move`, and for a `discard` of a member of a group, the records of up to 255 more discards (F-230; M2R-3); the largest inline table (F-110); and a full seen list (F-108). Over 14 MiB [judgement, leaving room under F-117's 16 MiB], it refuses the batch, writing nothing, and the caller splits it into commits at boundaries that keep together the changes that must be atomic (M2 design 4.6; M2-D15).

## 7. Records

### Encoding

A record is a kind byte, a varint body length and a body. The body of a record of a known kind is a list of fields; a field is a tag byte, a varint value length and a value (design 6.5). The body of a record of an unknown kind is opaque (F-037).

| Part | Size |
|---|---|
| kind byte (high bit = must-understand) | 1 |
| body length | varint |
| body: fields, each a tag byte (high bit = must-understand), a varint value length and the value | body length |

- **F-118** A record is a kind byte, a minimal varint body length (F-003) and the body. The kind byte's high bit is the must-understand bit; its low seven bits are the kind number.
- **F-119** An encoded record (kind byte, length and body) is at most 1 MiB (1,048,576 bytes) (design 6.4).
- **F-120** A field is a tag byte, a minimal varint value length and the value. The tag byte's high bit is the field's must-understand bit. Field tags 0x00 and 0x80 are invalid in every record of a known kind. The body of a record of an unknown kind is opaque (F-037) and is not read as fields.
- **F-121** Within one record of a known kind, fields appear in strictly ascending order of the whole tag byte, so no tag appears twice. Any other order makes the segment malformed.
- **F-173** In a record of a known kind, a field tag byte whose low seven bits are a defined field number (1 to 12) but whose must-understand bit is set (0x81 to 0x8C) makes the segment malformed.
- **F-122** A known kind number written with the wrong must-understand bit (for example `put` as 0x81) is malformed. Kind bytes 0x00 and 0x80 are invalid.

### Record kinds

| Kind byte | Number | Name | Must-understand | Status in format 0 |
|---|---|---|---|---|
| 0x01 | 1 | `put` | no | defined |
| 0x02 | 2 | `move` | no | defined |
| 0x03 | 3 | `delete` | no | defined |
| 0x04 | 4 | `discard` | no | defined |
| 0x85 | 5 | `raise-min-writer` | yes | defined |
| 0x86 | 6 | `intent` | yes | reserved for garbage collection (M8) |
| 0x07 | 7 | `checkpoint` reference | no | reserved (M8); optional only while no segment is ever pruned |
| 0x08 or 0x88 | 8 | sharing slot | decided when defined | reserved |
| — | 9 to 127 | unassigned | — | — |

- **F-123** Writers of format 0 write only the kinds marked "defined". A reader of this draft treats the reserved kinds as unknown, by their must-understand bit (F-036, F-037), subject to F-185: `intent` (0x86) holds its segment and makes the vault read-only, and a `checkpoint` reference (0x07) is skipped. Neither 0x08 nor 0x88 is written in format 0.
- **F-124** There is no `rekey` record. The cutoff is the key file's `cutoff` block (section 4; design 8.5 correction, R7-4, R7-20). No kind number is assigned to `rekey`.

### Field tags

Field tags mean the same thing in every record kind that uses them [judgement].

| Tag | Name | Value | Value length |
|---|---|---|---|
| 0x01 | node id | 16 bytes (F-125) | 16 |
| 0x02 | parent id | 16 bytes | 16 |
| 0x03 | name | name bytes (F-131 to F-134) | 1 to 1,024 [judgement] |
| 0x04 | node kind | u8: 0x01 file, 0x02 folder | 1 |
| 0x05 | size | one minimal varint filling the whole value | 1 to 9 |
| 0x06 | modified time | i64 nanoseconds since the Unix epoch | 8 |
| 0x07 | executable | u8: 0x00 or 0x01 | 1 |
| 0x08 | chunk list | chunk-list entries back to back (F-126) | 0 or more |
| 0x09 | base | version ids, 32 bytes each, ascending, unique | a multiple of 32, from 32 to 8,192 (1 to 256 ids [judgement]) |
| 0x0A | written time | i64 nanoseconds since the Unix epoch | 8 |
| 0x0B | target version | one version id | 32 |
| 0x0C | level | u16 | 2 |
| 0x7F | author signature | reserved; not written in format 0 | — |

Which fields each kind takes (R required, O optional, — forbidden):

| Field | `put` file | `put` folder | `move` | `delete` | `discard` | `raise-min-writer` |
|---|---|---|---|---|---|---|
| 0x01 node id | R | R | R | R | R [judgement] | — |
| 0x02 parent id | R | R | R | — | — | — |
| 0x03 name | R | R | R | — | — | — |
| 0x04 node kind | R (0x01) | R (0x02) | — | — | — | — |
| 0x05 size | R | — | — | — | — | — |
| 0x06 modified time | R | R | — | — | — | — |
| 0x07 executable | R | — | — | — | — | — |
| 0x08 chunk list | R | — | — | — | — | — |
| 0x09 base | O | O | R (exactly 1 id) | R | — | — |
| 0x0A written time | R | R | R | R | R | — |
| 0x0B target version | — | — | — | — | R | — |
| 0x0C level | — | — | — | — | — | R |

A `put` is a file or a folder by its node kind field. `discard`'s node id is this draft's addition [judgement: design 6.5 says only "a version id the user resolved away"; the node id lets a reader find the node without searching every version].

- **F-172** A field of a record of a known kind is **known** when its whole tag byte is one of 0x01 to 0x0C. A record of a known kind carries every known field marked R for it in the table above and no known field marked —, and each known field's value has a length and a value that the field table allows, together with F-125 to F-136. Anything else makes the segment malformed.
- **F-175** In format 0, tag 0x7F (the reserved author signature) is an unknown optional field (F-037), and tag 0xFF is an unknown must-understand field (F-036).
- **F-125** A node id is 16 random bytes. The root folder's fixed id is 16 zero bytes [judgement: the design does not fix the root's id]. No record's node id is the root id; a parent id may be. A node id other than the root's is not all zero.
- **F-126** A chunk-list entry starts with a location byte:

| Location byte | Meaning | Then |
|---|---|---|
| 0x01 | in a pack | chunk id (32), pack id (16), offset (varint), sealed length (varint), plain length (varint) |
| 0x02 | inline in this segment | chunk id (32), plain length (varint) |
| 0x03 | inline in another segment | chunk id (32), segment id (16), plain length (varint) |

A pack id and a segment id are object ids (F-012). An entry of location 0x02 names a chunk in the inline table of the segment that holds the record; a segment cannot name itself by its id, because its id is a hash of its own bytes. Any other location byte is malformed.
- **F-127** In a chunk-list entry, the plain length is 1 to 16 MiB, and for locations 0x02 and 0x03 at most 1 MiB, the most an inline chunk holds (F-110), so a longer inline entry, which could never resolve, is too large (F-008); for location 0x01 the offset is at least 42, the sealed length is the plain length + 40, and the offset plus the sealed length is at most 33,554,336 (the pack cap of F-098, less the 4-byte trailer and the smallest sealed footer of 92 bytes); for location 0x02 the chunk id and plain length match an entry of this segment's inline table. The plain lengths of a record's entries sum to its size. Anything else makes the segment malformed.

Entries list the file's content in order; no reader can check that from the bytes, so it is not part of F-127.
- **F-176** An entry of location 0x03 resolves only in the named segment once that segment is present, its bytes hash to the segment id, and it authenticated and decoded fully. While that segment is missing, not delivered, or held under F-036, the chunk is "waiting". If the segment was refused by a decoder (F-008), or its inline table has no entry with that chunk id and plain length, or the chunk id does not match under that segment's key (F-045), the chunk is refused as F-095 does: only the content of the versions that name it is unreadable, and the segment that holds the entry is not made malformed. A segment that the acceptance filter refused is not refused in this sense, and resolves the entry (F-235).
  *(Note beside the original, 2026-12-09, by the main Claude session: M2 design decision M2-D30. Until draft 5 the third sentence began "If the segment was refused, or ..." and the rule ended at "not made malformed." "Refused" here is F-008's refusal by a decoder, which defines the word for this document; a segment that the acceptance filter refused (F-218) passes this rule's first sentence, since it is present, hashes to its id, and authenticated and decoded fully. Without this reading, a legitimate file whose chunk sat in a segment the replacing device had not merged would become unreadable.)*
- **F-128** The written time is the time the writer gives the encoder (F-179) when it makes the record, normally its clock. It is part of the record's bytes, so every device sees the same time for the same version; conflict order uses (written time, version id) (design 7.1) [judgement: the design does not say where "writer's time" is stored; storing it in the record keeps the version id and the order together].
- **F-129** A record's **version id** is the SHA-256 of the record's exact encoded bytes as they appear in the segment body, from its kind byte through the last byte of its body. [judgement: design 6.5 says "the record body"; including the kind byte and length keeps a `put` and a `move` with equal bodies apart.] Unknown optional fields are included (F-037).
- **F-131** A name is not empty, is not `.` or `..`, and holds no `/` and no NUL byte (`names.ValidSegment`). Anything else makes the segment malformed.
- **F-132** A writer stores each name in NFC (`names.NFC`). A name that is not valid UTF-8 is stored with its invalid bytes unchanged and its valid stretches in NFC, so a valid Linux name is never refused at write time [judgement: design 6.5 says "UTF-8"; this follows `internal/names` and the rule that valid Linux names are never refused].
- **F-133** A reader uses a name's stored bytes as they are, without normalising them again, so every device renders the same name. A name that is not NFC, or not valid UTF-8, is accepted; `doctor` reports it. How it is shown or materialized is the sanitiser's job (design 7.6, M3).
- **F-134** A name is at most 1,024 bytes [judgement: above every file system name limit this draft knows of].
- **F-135** A `put` of a folder has no size, executable bit or chunk list. A `put` of a file whose size does not equal the sum of its chunk-list entries' plain lengths is malformed. An empty file has a chunk list of length 0 and size 0.
- **F-136** A `raise-min-writer` record's level is a u16 of at least 1. Merged `raise-min-writer` records only raise the effective minWriter (F-189), never lower it.
- **F-184** A `raise-min-writer` record whose level is above its own segment's writer format level (F-101) makes the segment malformed.

### What the kinds mean

This is explanation, not a rule (it was F-130 in draft 1); M2 defines how records combine. `put` makes a new version of a node: a new node if it has no `base`, otherwise a version that replaces the versions its `base` lists. `move` makes a new version with a new parent or name that inherits the content, size, modified time and executable bit of its single base [judgement: design 6.5 says it "inherits the chunk list of its base"; this draft inherits the other file attributes too]. `delete` is a version that ends the node and replaces its `base`. `discard` names a version the person resolved away (design 7.1, J5). `raise-min-writer` raises the effective minWriter to its `level` (F-189); it needs only the vault key (design 6.5).
*(Note beside the original, 2026-12-09, by the main Claude session: M2 design decision M2-D1. How records combine is now F-199 to F-210 below, and the tree listing that checks it is F-211 in section 9.)*

### How records combine into a tree (M2)

These rules say which tree a device shows from the records it has merged (design 6.5, 7.1; M2 design 3.3). Each is defined on the set of records, never on the order in which they arrived, so devices that merged the same records, refused the same versions and released the same orphan roots show the same tree (F-211). A device has **merged** the records of the segments it admitted (F-185) that no rule holds (F-036, F-220) and that decoded fully (F-116); a version is **present** when a merged record has its version id. A device's **refused versions** are the versions of the segments it refused, with the node and base ids it recorded for them (F-218); a device that never saw a refused segment has none for it. Written times compare as signed integers, and version ids and node ids as unsigned numbers, byte by byte. The merge rests on decisions 6, 8, 17, 18 and 30 of section 12, and on decision 13's cap of 256 base ids. F-206 waits for the owner's answer to the M2 design's question 2 (its 13.2). A rename and an edit of one node made apart both stay heads and show as a conflict, as the design's decision 15 says; the owner's answer to the M2 design's question 1 may change that.

- **F-199** Each merged `put`, `move` or `delete` record is a **version** of the node its node id names (a `move` only as F-202 allows), identified by its version id (F-129): records with equal version ids are one version, however many segments hold them, and where a version's segment matters (its device label and time, F-106, F-107), it is the holding segment with the smallest object id [judgement]. A `discard` is not a version (F-203), a `raise-min-writer` only raises the effective minWriter (F-189), and a record of any other kind that reaches the merge, which can only be an optional kind such as a `checkpoint` reference (F-036, F-037), is ignored (design 6.1 principle 4, 7.1).
- **F-200** Each base id of a version v of node n is first replaced through the device's refused versions of n: an id that names a refused version of n that is not present is replaced by that version's own base ids, and so on until no id names a refused version of n that is not present, a visited set ending any loop (R7-16; M2-D29). An id that names a refused version of another node is not replaced, and like any other id of another node it never counts (M2 tree layout, condition LR-6). Each resulting id that names a present version of n is a **counted base** of v; an id that names no present version counts once a version of n with that id is present; an id that names a version of another node never counts, and `doctor` lists the record [judgement: in format 0 a base across nodes has no meaning].
  *(Note beside the original, 2026-12-09, by an agent for the main Claude session: the M2 tree layout (`docs/design-m2-tree-layout.md`), condition LR-6 of its review and the note beside its decision L-4, as the note beside M2 design 3.3 step 2 applies them. Until draft 6 the first sentence read: "Each base id of a version v of node n is first replaced through the device's refused versions: an id that names a refused version that is not present is replaced by that version's own base ids, and so on until no id names a refused version that is not present, a visited set ending any loop (R7-16; M2-D29)." and the second sentence was not there. A refused version of another node could then replace a base, so node n's heads depended on another node's refused version, and a removal, which derives again only the nodes that lost a record, would leave n showing a conflict copy that a fresh merge of the smaller set does not show (layout 3.1). Only records with bases across nodes, which a holder of the key must write on purpose, reach this.)*
- **F-201** The **heads** of a node are its versions that no counted base (F-200) of a version of that node names. A head that is a `delete` is a **delete head**; it is never rendered (design 7.1).
- **F-202** A `move` takes its node kind, size, modified time, executable bit and chunk list from its base, followed through `move`s to a `put`, each step replaced through refused versions as F-200 says, with the latest present resulting version (F-205) taken when there are several [judgement]; the segment that holds that `put` is the move's **content home**, whose inline table the `put`'s location-0x02 entries name (F-126). A move whose chain reaches a `delete` is not a version, and `doctor` lists it. A move whose chain reaches an id that is not a version of its own node, whether no record has that id or it names another node's version, or that reaches no id at all, is a version whose **content is waiting** [judgement for no id] (design 6.5; section 12, decision 18; M2-D11; M2 tree layout, decision L-4).
  *(Note beside the original, 2026-12-09, by an agent for the main Claude session: the M2 tree layout (`docs/design-m2-tree-layout.md`), its decision L-4, as the note beside M2 design 3.3 step 3 applies it. Until draft 6 the last two sentences read: "A move whose chain reaches a `delete`, or a version of another node, is not a version, and `doctor` lists it. A move whose chain reaches an id that is not present, or no id at all, is a version whose **content is waiting** [judgement for no id] (design 6.5; section 12, decision 18; M2-D11)." Telling another node's version from an id that no record has needs an index of every version, which the layout does not keep (its decision L-2). Nothing is lost, since a writer could already make such a move by naming an id that does not exist; `doctor` finds such records with its own pass (M4).)*
- **F-203** A `discard` of node n **applies** while its target is a present version of n that is not a `delete`; one whose target is not present applies once that version is present. A discard whose target is a `delete` [judgement], a version of another node, or all zero bytes is inert, and `doctor` lists one of the last two. The **kept heads** of n are its heads that are not deletes, less the targets of its applied discards; but if n has heads that are not deletes and those targets include all of them, none of n's discards applies, n's discards are **void**, and every such head is kept, so two opposite resolutions never hide both copies (design 7.1; M2-D7). A discard ends no head. A version whose counted bases name every head of n ends a void state, since n then has that one head; when every copy of n is to go, that version is a `delete` (F-230; M2-D54, M2R-4).
- **F-204** The kept heads of a node are **grouped**: two file versions are in one group when their parent ids, stored name bytes, sizes, executable bits and lists of (chunk id, plain length) are equal, and two folder versions when their parent ids and stored name bytes are equal; modified times and chunk locations are not compared, and a file version and a folder version are never in one group (M2-D5). A version whose content is waiting (F-202) is a group of its own until its content is present [judgement].
- **F-205** Versions are ordered by written time (F-128), then by version id; the larger is the **later** (M2-D4). A group's **representative** is its latest member, and a node's **winner** is its group with the latest representative. Every other group of a file node is a **conflict head**, whose representative is shown as a copy of the node, placed from its own parent id by F-207 and F-208 (M2R-2); the name it shows under is the mirror's (design 7.1; M3). A folder node shows only its winner, and its other groups stay in its history (M2-D6). A node's kind is its winner's kind; if the winner's content is waiting, the node shows with its content waiting, and a conflict group whose content is waiting is kept, never dropped [judgement].
- **F-206** A node is **live** when it has a kept head (F-203), **deleted** when it has heads and every head is a `delete`, and **unknown**, and not shown, when it has no version. A deleted folder is **kept for its children** when a walk up meets it: from each live node, a walk starts at the parent id of its winner's representative and at that of each of its conflict heads' representatives (M2R-2), and goes up through the parent ids that place each folder it meets (F-207); every deleted folder met is kept for its children, and the walk goes on from that folder's own placement. A walk stops at the root, at a node it already visited, and at a parent that F-207 does not take as a folder. A folder kept for its children is placed from the latest present version, other than a `delete`, that its delete heads' counted bases name, and is an orphan root (F-207) when there is none (design 7.2.1; M2-D8).
- **F-207** A live node is placed from its winner's representative, each conflict head from its own representative (M2R-2), and a folder kept for its children from the version F-206 names; a node's kind is its winner's, or for a deleted node that of its latest present version other than a `delete`. A parent id of 16 zero bytes places it in the root. A parent id equal to the node's own id, or naming a file node, live or deleted, places it under `Recovered` at once (F-210), and `doctor` lists the record [judgement: a file never holds children]. A parent id naming a node with no version, or a node whose kind is not known yet (its winner is a `move` whose content is waiting, F-202), makes it an **orphan root**: it and everything under it are waiting for data until the device **releases** it, at least 1 hour [judgement, design 6.5] after it first saw it, once a full listing of `log/` and `packs/` has run after that time, and it is then placed under `Recovered`. Any other parent id places it in that parent folder. Once the parent's kind is known, a folder takes the node home and a file sends it to `Recovered`, with no record (design 6.5; M2-D69).
- **F-208** Each folder has one parent edge, the one F-207 places it by. In each cycle of such edges, the edge given by the latest version (F-205) is not used, and the folder it would place goes under `Recovered`, with everything under it, at once; a later merge that ends the cycle brings the folder home with no record. This equals adding the edges in ascending order and skipping any edge that would close a cycle (design 6.5, 7.1; M2-D3).
- **F-209** In each folder shown, the root and `Recovered` included, the children whose stored names have equal **collision keys** form a collision group (design 6.5; M2R-37). The collision key of a stored name is computed from its bytes in three steps, exactly as `names.CollisionKey` computes it:
  1. **Split.** Reading from the first byte, a byte sequence that is a well-formed UTF-8 encoding of a Unicode scalar value (no overlong form, no surrogate, nothing above U+10FFFF) is one character; any other byte is a **stray byte** on its own, and reading goes on at the next byte. A **stretch** is a maximal run of characters between stray bytes, and may be empty. Stray bytes go into the key unchanged and in place; steps 2 and 3 apply to each stretch on its own, so no step joins characters across a stray byte.
  2. **Fold.** Decompose the stretch to NFD, then replace each character by the representative of its fold class: the member with the smallest code point that is not of general category Mn (nonspacing mark), or, when every member is of category Mn, the member with the smallest code point. A character's **fold class** is the set of characters equivalent to it under the simple case folding of the Unicode Character Database, the set that Go's `unicode.SimpleFold` iterates over from it [recall: that this set is exactly what the C and S mappings of CaseFolding.txt make equivalent]; a character with no case is alone in its class.
  3. **Decompose again.** Decompose the result of step 2 to NFD, which puts combining marks back in canonical order should folding change a mark's combining class.

  NFD here is Unicode Normalization Form D (UAX #15), full canonical decomposition and then canonical ordering, applied to the characters it decomposes (the stretch in step 2, the result of step 2 in step 3) after U+034F COMBINING GRAPHEME JOINER has been inserted among them, exactly as `norm.NFD` of `golang.org/x/text/unicode/norm` v0.44.0 computes it. Where U+034F goes is decided on those characters as they stand, in order, before any decomposition or reordering. For this a **non-starter** is a character whose canonical combining class is not 0, or whose NFC_Quick_Check is Maybe, one that NFC can join to the character before it; under Unicode 15.0.0 the characters of class 0 that are non-starters by the second test are these 72: U+1161 to U+1175, U+11A8 to U+11C2, and U+09BE, U+09D7, U+0B3E, U+0B56, U+0B57, U+0BBE, U+0BD7, U+0CC2, U+0CD5, U+0CD6, U+0D3E, U+0D57, U+0DCF, U+0DDF, U+102E, U+1B35, U+11127, U+1133E, U+11357, U+114B0, U+114BA, U+114BD, U+115AF and U+11930; every other character is a starter. A character's **lead** and **trail** are the numbers of non-starters before the first starter and after the last starter of its full compatibility decomposition (NFKD: the character itself when it has none, and L V or L V T for a Hangul syllable), both the whole length when that decomposition holds no starter. A count starts at 0 before the first character; then, for each character C in order: if C's lead is 0, the count becomes C's trail; otherwise, if the count plus C's lead is more than 30, U+034F is inserted before C and the count becomes C's lead; otherwise the count grows by C's lead. This is not the Stream-Safe Text Process of UAX #15 (section 13), which counts as non-starters only characters whose combining class is not 0: the key of `a` followed by 31 U+0301 holds U+034F before the 31st mark under both, but the key of U+AC00 followed by 30 U+0301 holds it before the 30th mark, where that process inserts none [repo: the norm code under `vendor/`, `streamSafe.next`, and the non-starter counts of its table generator, `maketables.go` of the same module version, which `vendor/` leaves out, read on 2026-12-09 with UAX #15 revision 58; this rule was checked under Go 1.26 against `names.CollisionKey` on every code point before 30 and before 31 U+0301 and on 300,000 random strings, with no difference (section 13); recall: that the norm package's Unicode 17.0.0 tables, which only Go 1.27 builds, give the same insertion points]. The Unicode tables are the build's: for NFD, the norm package's Unicode 15.0.0 tables under Go 1.26 and its 17.0.0 tables from Go 1.27 (its build tags); for fold classes and category Mn, the Go release's own `unicode` tables, Unicode 15.0.0 in Go 1.26.0 (Go 1.27's are not checked here). So `Readme.TXT` and `README.txt` both have the key `README.TXT`; `é` (U+00E9) and `e` followed by U+0301 both have `E` followed by U+0301; `k`, `K` and the Kelvin sign U+212A all give `K`; U+0345 gives U+0399; the sharp s U+00DF gives itself and U+1E9E gives U+00DF, so neither matches `ss`. Two builds with different tables can disagree on a key, which changes only which names collide, and so a shown name, never data (design 6.5; F-055).

  In a collision group of two or more, members are ordered by **placement-since**, smallest first, then by node id. A version's placement-since is its written time, unless it has counted bases (F-200) with the same parent id and the same stored name bytes, in which case it is the smallest placement-since among those bases [judgement]; a node's is that of the version it is placed from (F-207): its winner's representative, or for a folder kept for its children the version F-206 names. So the node that held a name first keeps it, and later edits or another node's rename never take it away (M2-D9). The first member keeps its stored name. Then the other members of all of the folder's collision groups are named one at a time, in ascending order of (placement-since, node id) [judgement]: each is shown with a space, `(`, the first 8 lower-case hex characters of its node id and `)` inserted before its extension, the last `.` and the bytes after it unless that `.` is the name's first or last byte, or added at the end when it has no extension [judgement], so `plan.txt` becomes `plan (1a2b3c4d).txt`. If that name's collision key equals the key of a name already shown in the folder (the stored name of a child that keeps it, or a name given before), 16 and then 32 hex characters are used, and the 32-character form stays even if it still collides [judgement]. Names are used as stored (F-133): no NFC again, no Windows forms and no sanitiser, which are the mirror's (design 7.6; M3).
- **F-210** `Recovered` is a folder in the root that no record names and that has no node id. What it holds is derived on every merge and never written back, so a late parent, or a move that ends a cycle, brings a node home with no record (design 6.5). Its name is chosen after those of the root's other children (F-209): `Recovered`, unless its collision key equals that of a name shown in the root; then `Recovered (CloudCrypt)`, and if that collides too, `Recovered (CloudCrypt 2)`, `Recovered (CloudCrypt 3)` and so on, the first that collides with no name shown in the root [judgement: the M2 design says only that the name is lengthened like a suffix] (M2-D10).

## 8. The recovery key's displayed form

The recovery key is 256 random bits shown to a person to write down (design 6.2, Condition 11).

### Character set

The characters are Crockford's base 32 [recall: the alphabet as Douglas Crockford published it], chosen for people typing by hand:

| Value | 0–9 | 10–17 | 18–19 | 20–21 | 22–26 | 27–31 |
|---|---|---|---|---|---|---|
| Character | `0`–`9` | `A`–`H` | `J` `K` | `M` `N` | `P` `Q` `R` `S` `T` | `V` `W` `X` `Y` `Z` |

So the 32 characters in value order are `0123456789ABCDEFGHJKMNPQRSTVWXYZ`. The letters I, L, O and U are not used.

- **F-137** The displayed form is 58 characters: the version character `1`, four fingerprint characters, 52 key characters and one check character, all from the alphabet above.
- **F-138** The 52 key characters carry the 256 bits: the 32-byte recovery key as a bit string, most significant bit of byte 0 first, followed by four zero bits, cut into 52 groups of 5 bits, each written as the character of that value.
- **F-139** The four fingerprint characters are the first 20 bits of the vault id, most significant bit first, cut into 4 groups of 5 bits [judgement: the vault id is random and already public in every key file, so its own bits serve; no hash is needed].
- **F-140** The check character is computed with the Luhn mod N algorithm for N = 32 [recall: the algorithm's name and its detection of every single-character error] over the 57 values before it (version, fingerprint and key characters): starting from the rightmost of the 57 values and moving left, with a factor that starts at 2 and alternates 2, 1, 2, 1, …, each value is multiplied by the factor, the product is reduced to (product div 32) + (product mod 32), and the results are summed. The check value is (32 − (sum mod 32)) mod 32. Residual: the check catches every single-character error and every swap of two adjacent different characters except `0` with `Z` (values 0 and 31: 2 × 31 reduces to 1 + 30 = 31, so the pair sums to 31 in either order). A check that catches every adjacent swap, such as Damm's over a quasigroup of order 32, is the alternative; that is decision 10's.
- **F-141** A displayed key is valid when the same sum taken over all 58 values, starting from the check character with a factor of 1 and alternating 1, 2, 1, 2, …, is a multiple of 32.
- **F-142** A recovery key is shown as 15 groups separated by `-`: the version character and the four fingerprint characters as one group of 5, the 52 key characters as 13 groups of 4, and the check character alone. For example: `1XXXX-XXXX-…-XXXX-C` (the X's and C stand for real characters).
- **F-143** When reading a typed key, the reader ignores `-`, spaces and tabs, reads letters in either case, reads `O` and `o` as `0`, and reads `I`, `i`, `L` and `l` as `1`. Any other character, including `U`, a carriage return or a line feed, refuses the input with "This is not a CloudCrypt recovery key." A caller that reads the key as a line from a terminal or a file removes the line's ending (a line feed, or a carriage return then a line feed) before it passes the text to the reader.
- **F-181** A reader checks a typed recovery key in this order and gives the message of the first check that fails: F-143 (characters), F-145 (version character), F-144 (length, check character and padding bits), then F-146 (fingerprint).
- **F-144** After reading, a key whose length is not 58, whose check fails, or whose last key character's four low bits are not zero is refused with "This recovery key has a typing mistake; check it and try again."
- **F-145** A first character, when there is one, other than `1` is refused with "This recovery key was made by a newer CloudCrypt."
- **F-146** The reader tries a recovery key only on key files whose own vault id's first 20 bits match its fingerprint. A key whose fingerprint matches no key file the reader would try (after F-171) is refused before any key work with "This recovery key belongs to a different vault."
- **F-147** The recovery slot's wrapping key is HKDF-SHA256 with the 32 recovered bytes as the secret, the recovery slot's 16-byte salt as the salt, and the info `cc0/recovery` (F-041 table), with no Argon2id (design D5, D8).

## 9. Test vectors

- **F-148** `make vectors` runs `go test ./internal/format -run '^TestVectors$' -count=1 -args -update-vectors`: with that flag, `TestVectors` deletes `testdata/vectors`, writes every vector of the table into `testdata/vectors/<name>/` from the reference code, then checks the files it wrote. Without the flag, `TestVectors` regenerates every vector in memory (a vault vector in a temporary folder, through `store.Folder.PutNew`) and fails on any byte that differs from the files, naming the vector, the file and the first differing offset, and on a missing or extra file or vector folder (design 6.9, D2).

`make vectors` then rewrites `doctor`'s report on the golden vault of `vault-small` (`cmd/cloudcrypt/testdata/doctor-vault-small.txt`), which names that vault's files, through `TestRunDoctorGoldenVault`'s flag `-update-golden`.

- **F-149** The vector set is exactly the vectors named in the table below, and their input names are exactly the list after it; `TestVectors` reads both from this document and fails when the reference code's differ. Each vector's folder holds `inputs.txt` and the output files the table names. `inputs.txt` and every other `.txt` output are lines `name = value`, with one space on each side of `=`, each ended by a line feed, with no blank or comment lines; in `inputs.txt` the names come in the order of the input-name list, then by suffix [judgement].
- **F-150** The key-file and vault vectors use the test-only Argon2id numbers, 64 KiB of memory, 1 pass and 1 lane, called the **test floor** [judgement], and the vector inputs state them (RC-5). Production code never uses them (design D2). A reader at the production floor refuses their password slots by design (F-076) and reads them through the recovery slot or with the test floor.
- **F-151** The vectors' bytes come from a deterministic source: for vector name v, the seed is SHA-256 of the ASCII bytes `cc0/test-vectors/` || v, and the byte stream is SHA-256(seed || 0) || SHA-256(seed || 1) || …, with each counter a big-endian u64 (F-001). Every nonce, salt, id, tag, vault key and recovery key the reference code draws for that vector comes from this stream, in the order the reference code draws them [judgement]. A draw of a vault id, key id, device tag or node id that gives 16 zero bytes (F-039, F-053, F-102, F-125) is discarded and the next 16 bytes of the stream are drawn instead; a second zero draw in a row means the source is broken, and the draw fails. Only the reference code needs this to regenerate a vector; `inputs.txt` states every drawn value a decoder needs, so a decoder never does. Each vector's content (file contents, names, labels, the commits of a vault) and its order of draws are those of its generator in `internal/format/vectors_*_test.go`, whose doc comment states the draw order. A test recomputes every vector that is not a vault from its `inputs.txt` alone and compares the result with the stored outputs (`TestGoldenOtherVectors` in `internal/specdecoder`).
- **F-179** Every encoder takes the times it writes (a segment's time, a record's written time, a `put`'s modified time) as parameters and never reads a clock itself. In the vectors, the n-th time the reference code asks for, counting from 0, is `clock_start` + n × `clock_step` nanoseconds, with both numbers in the vector's inputs: for each record in order, a `put`'s modified time and then its written time (only the written time for a `move`, `delete` or `discard`, and none for a `raise-min-writer`), then the segment's time once its records are made. The vectors use `clock_start` = 1796083200000000000 (2026-12-01T00:00:00Z) and `clock_step` = 1000000000 [judgement].
- **F-152** Production code never obtains a deterministic source. The only way to make one is an exported name that begins with `TestOnly`, which the repository rule in `internal/archtest` already forbids in non-test files (design D2).
- **F-153** The independent decoder, written from this document alone and importing no package of this module (`TestArchSpecDecoderIndependent` in `internal/archtest` fails on any such import), reads the golden vaults of vectors `vault-small`, `vault-conflict` and `vault-replaced-key` through their recovery slots, with the recovery keys in their inputs as bytes, so section 8's checks of the typed form do not apply; opens every password slot with the passwords in the inputs and the test floor (F-150); and writes the listing of F-180, which equals each vector's `expected.txt` byte for byte (design 6.9, 11.1). Building a tree from the records is M2's (section 11).
- **F-180** The decoder's listing is ASCII text, one line per item, each field separated by one space and each line ended by a line feed (0x0A), with the lines in ascending byte order and no line twice. It has one line per segment that authenticated and decoded fully, `segment <object id, 32 hex> <device tag, 32 hex> <sequence number, decimal>`; one line per record, unknown kinds included, `record <version id, 64 hex> <segment object id, 32 hex> <index of the record in its segment from 0, decimal> <kind byte, 2 hex>`; one line per field of a record of a defined kind (`put`, `move`, `delete`, `discard`, `raise-min-writer`), unknown fields included, `field <version id, 64 hex> <tag byte, 2 hex> <value as stored, without its tag byte and length, in hex, or - when empty>`; and one line per distinct chunk id named by any chunk-list entry, `chunk <chunk id, 64 hex> <plain length of the plaintext read, which equals the entry's, decimal> <SHA-256 of the plaintext, 64 hex>`. A record of an unknown or reserved kind has a record line and no field lines (F-037, F-123). All hex is lower-case [judgement]. The listing reports decoding, not merging: the acceptance filter (F-185) does not apply to it. A vector's vault holds no segment held under F-036 and no chunk-list entry that cannot be resolved, so a decoder that meets either writes no listing and fails.
- **F-178** Every plaintext layout of sections 4 to 8 has a decoder that takes the plaintext bytes, and each has a fuzz target that calls it directly or seals the fuzzed plaintext under a fixed key: the key file outside its sealed values (F-074 steps 1 to 3), the `history` plaintext, the `cutoff` plaintext, the `keycheck` plaintext, the pack outside its sealed values, the footer plaintext, the segment outside its sealed block, the segment body, a record, a chunk-list entry, and the typed recovery-key reader (F-143) (design 11.2, RC-6).

The vectors (F-149). Each vault vector's folder holds its vault folder as `vault/`, with `keys/`, `packs/<xx>/` and `log/<xx>/` under their real names, and its listing (F-180) as `expected.txt`.

| Name | Content | Inputs |
|---|---|---|
| `hkdf` | the 32-byte key for every label of F-041's table but the password key, one `label = value` line each in `keys.txt`, in the table's order (pack, footer, log, history, keycheck, cutoff, chunkid, recovery, snap): each from `vault_key` and `salt`, except chunkid (no salt) and recovery (`recovery_key` and `salt`) | `vault_key`, `salt`, `recovery_key` |
| `chunk-id` | a chunk id, as `chunk_id` in `outputs.txt` | `vault_key`, `chunk` |
| `argon2id` | a password wrapping key with the test numbers, as `password_wrapping_key` in `outputs.txt` | `password`, `salt`, `argon2_memory_kib`, `argon2_passes`, `argon2_lanes` |
| `slot` | a sealed password slot, its 88-byte body as `slot.bin` | as `argon2id`, with `salt` the slot's own password salt, plus `vault_key`, and in `header` the F-052 header of the key file the slot was taken from |
| `key-file` | a vault's first key file, as `key-file.cck` | `vault_key`, `vault_id`, `key_id`, `key_generation`, `file_gen`, `password`, Argon2id numbers, `recovery_key` |
| `key-file-cutoff` | a vault's first key file, as `key-file.1.cck`, and the key file of its key replacement, as `key-file.2.cck`: a new key of the next generation, a new password and recovery key, the first key in its `history` block, and one `cutoff` block retiring the first key with no run (no segment was written; `vault-replaced-key` has a run) | as `key-file`, for each key with the suffixes `.1` and `.2`; `vault_id` and the Argon2id numbers once |
| `pack` | a pack of several chunks, as `pack.ccp` | `vault_key`, `key_id`, `chunk` (several) |
| `segment` | a segment with inline chunks and every defined record kind, as `segment.ccj` | `vault_key`, `key_id`, `device_tag`, `device_label`, `clock_start`, `clock_step`, `chunk` (several) |
| `vault-small` | a small vault folder and its listing: one key, one device and three commits, one of a file of 1 MiB + 1 byte, so that its chunks go to a pack (F-109) | as `key-file`, plus `device_tag`, `device_label`, `clock_start`, `clock_step` |
| `vault-conflict` | a vault in which two devices edited one file, and its listing | as `vault-small`, with `device_tag` and `device_label` for each device, suffixed `.1` and `.2` |
| `vault-replaced-key` | a vault after a key replacement, and its listing | as `vault-small`, with `vault_key`, `key_id`, `key_generation`, `file_gen`, `password` and `recovery_key` for each key, suffixed `.1` and `.2`; `vault_id` and the Argon2id numbers once |
| `recovery-key` | a displayed recovery key, its fingerprint, check character and slot wrapping key (Condition 11), as `displayed`, `fingerprint`, `check_character` and `wrapping_key` in `outputs.txt` | `recovery_key`, `vault_id`, `salt` |
| `recovery-key-refusals` | six typed inputs, one each for F-143, F-145 and F-146 and one for each of F-144's three checks (check character, length, padding bits), with the expected messages as `message.1` to `message.6` in `outputs.txt`; a carriage return or a line feed (F-143) cannot be one line of `inputs.txt`, so that refusal is not in the vector | `recovery_text` (several), `vault_id` |

The input names: `vault_key` (32 bytes), `vault_id` (16), `key_id` (16), `key_generation` (decimal), `file_gen` (decimal), `salt` (16), `header` (bytes), `password` (the UTF-8 bytes after NFC), `argon2_memory_kib`, `argon2_passes` and `argon2_lanes` (decimal), `recovery_key` (32), `recovery_text` (the typed text, as written, not hex), `device_tag` (16), `device_label` (bytes), `clock_start` and `clock_step` (decimal nanoseconds), and `chunk` (plaintext bytes). Byte values are lower-case hex, `password` and `device_label` included, and numbers are decimal. When a vector has several values of one name, the names take the suffixes `.1`, `.2`, …: the n-th value belongs to the n-th key or device the reference code made, so a later key has a higher suffix, key generation and fileGen [judgement]. The vaults' file contents, names and labels are not inputs: they are fixed by each vault's generator (F-151), and `vault-small`'s alone would be about 2 MiB of hex.

Besides the listing, the independent decoder checks in each golden vault the writer rules the listing does not show: file names (F-013 to F-015), the header values this draft writes (F-026, F-055), fileGens and history blocks (F-054, F-064, F-065), a key replacement's `cutoff` block (F-070), each device tag's chain (F-103, F-104), seen lists (F-108), inline chunks (F-113), and the devices, keys and times against `inputs.txt` (F-107, F-151, F-179). A writer slip in any of these regenerates cleanly and keeps the same listing, so only these checks catch it.

The seam this proposes (decision 9 in section 12): `internal/seal` gains one source type through which every random draw goes (nonces, salts, ids, vault keys, recovery keys); production code obtains it only from a constructor that reads the operating system's random source; a second constructor, whose name begins with `TestOnly`, takes the vector name v and gives the stream of F-151, so no caller can give a seed that differs from the rule. (Built in M1 as `seal.Source`, `seal.SystemSource` and `seal.TestOnlySource`.) The encoders in `internal/format` take the source and the times (F-179) as parameters. `sealWithNonce` stays unexported. This keeps the rule of the `seal` package comment, that nothing outside the package can choose a nonce, true for production code.

### The tree listing (M2)

- **F-211** The **tree listing** of a vault is ASCII text, one line per item, fields separated by one space, each line ended by a line feed, in ascending byte order with no line twice. For each node that has a version (F-199) it has a line `node <node id, 32 hex> <state> <kind> <winner> <path> <waiting>`: state is `live`, `deleted` or `kept` (kept for its children, F-206); kind is `file`, `folder`, or `-` while not known (F-207); winner is the version id of the winner's representative (F-205) in 64 hex, or `-` for a node that is not live; path is the node's path as shown, or `-` when it is not shown or waits; and waiting is, for a node that waits for data, the 32-hex parent id that holds back the orphan root it waits under (F-207), or that root's own node id when it is a folder kept for its children with no version to place it from (F-206) [judgement], and otherwise `-`. For each conflict head (F-205) it has a line `conflict <node id, 32 hex> <representative's version id, 64 hex> <folder path> <waiting>`, where folder path is the path of the folder its representative shows in, or `-` while it waits, and waiting is as for a node. A path is `/` for the root, and otherwise `/` before each name shown from the root down, each as its bytes in hex, collision suffixes and the name of `Recovered` included (F-209, F-210). Conflict-copy names are not in it: they are the mirror's (C4). All hex is lower-case [judgement for the line forms]. The independent decoder writes the tree listing of each vault vector from its records alone (F-153), with no refused version and no orphan root released [judgement], and it equals the vector's `expected-tree.txt` byte for byte (design 6.9, C13; M2 design 3.4, M2-D1).

The vector table above names `expected-tree.txt`, and gains the vault vector that M2R-37 asks for (names that collide, a discard, a folder kept for a child and a cycle), in the change that builds the tree, M2's slice 2: `TestVectors` reads that table from this section (F-149), so it changes only with the vectors.

## 10. The M1 decisions

M1's design fixes four things before code (design section 12, "Decisions that M1's design fixes before code").

1. **The binary field tags.** Fixed in section 7: the kind numbers, the field tags and which kinds take them.
2. **The key file byte layout.** Fixed in section 4: the header, the block framing and order, each block's body, and the `cutoff` block (M1 item 10 as corrected by R7-4 and R7-20).
3. **How `store.PutNew` makes a file create-only.** Below.
4. **Chunk sizes.** Below.

### Create-only writes

- **F-154** `PutNew` creates a file at its final name only if no file of that name exists, and never replaces an existing file, on every operating system.
- **F-155** `PutNew` writes the bytes to a temporary file (F-016) in the final folder, flushes the file to disk, then moves it to the final name with a create-only rename.
- **F-182** After the rename, on Linux and macOS `PutNew` flushes the final folder, and a flush error fails the write, except an error that says only that the file system cannot flush a folder (EINVAL, ENOTSUP or EOPNOTSUPP), which is ignored, as `platform.WriteFileAtomic` does (`platform.SyncDir` itself returns every error; `platform.FlushUnsupported` names the three). On Windows it does not flush the folder and relies on `MOVEFILE_WRITE_THROUGH` [recall], as `platform.SyncDir` does nothing there. Microsoft documents that flag plainly only for a move done as a copy and delete, across volumes [recall]; whether a rename within one NTFS volume is on disk when `MoveFileEx` returns rests on that documentation and has not been power-cut tested.
- **F-183** Before `PutNew` publishes into a folder, the entries of that folder and of the kind's folder are on disk: `PutNew` flushes the parent of each folder on its path that it creates, and of each that this process has not yet flushed into its parent (an earlier flush failed, or another process made the folder), under the same rule as F-182 (design 6.1, principle 1). On Windows this does nothing, and a new folder's entry is not known to be on disk when `PutNew` returns [recall]; flushing a folder handle opened with `FILE_FLAG_BACKUP_SEMANTICS` is to be tried on the hosted Windows runner.
- **F-156** If the final name already exists, `PutNew` reads that file. If its bytes equal the new bytes, the write has already happened (a retry after a crash), and `PutNew` flushes the final folder as F-182 says, since the earlier attempt may have stopped before its flush, then succeeds. Otherwise the existing file is left as it is, `doctor` reports it, and the writer seals its content again with a fresh salt, which gives new bytes and so a new name. Because names are hashes of ciphertext with fresh random salts, two different writes never want the same name except by such a retry or a damaged file.
  *(Note beside the original, 2026-12-09, by the main Claude session: M2 design 11.1, condition M2R-35, and decision M2-D71. A key file written back when the person accepts the folder (F-226) is never sealed again, since its exact, already authenticated bytes are the point, so this rule's re-seal does not apply to it: when its name holds other bytes, it is written under the misnamed name `keys/<fileGen>-<hash32>-restored-<k>.cck` instead, which readers read by content (F-015's note, F-019).)*
- **F-157** If the vault folder's file system supports neither a create-only rename nor, on Linux and macOS, a hard link (Windows has no fallback), the writer refuses to write to that vault with "This folder's file system cannot make create-only writes", and reading continues [judgement].

How each operating system gives a create-only rename [recall for every row; each needs a check on the hosted CI runners before M1 exits, including the Windows folder-flush fact of F-182]:

| System | First choice | Fallback | Notes |
|---|---|---|---|
| Linux | `renameat2` with `RENAME_NOREPLACE`; fails with "exists" if the name exists | `link` to the final name, then remove the temporary name; `link` fails with "exists" if the name exists. The rename answering EINVAL, ENOSYS, ENOTSUP or EOPNOTSUPP selects the fallback; `link` answering EPERM, ENOTSUP, EOPNOTSUPP or ENOSYS means no hard links (F-157); any other error fails the write [recall for which file systems answer which] | `RENAME_NOREPLACE` needs kernel 3.15 or later and support from the file system; others answer "invalid argument", which selects the fallback. Some FUSE and network file systems support neither. |
| macOS | `renamex_np` with `RENAME_EXCL` | `link`, then remove the temporary name, with the same errors as on Linux | `renamex_np` exists from macOS 10.12. |
| Windows | `MoveFileEx` without `MOVEFILE_REPLACE_EXISTING`, with `MOVEFILE_WRITE_THROUGH`; fails with "already exists" if the name exists | none: `ERROR_NOT_SUPPORTED` or `ERROR_INVALID_FUNCTION` means F-157 [recall] | Go's `os.Rename` passes `MOVEFILE_REPLACE_EXISTING`, so it cannot be used. Sharing-violation errors are retried as `platform.RenameWithRetry` does. Go's `os.File.Sync` on a folder handle fails on Windows [recall], which is why F-182 skips the folder flush there. |

The temporary prefix: `platform.WriteFileAtomic` today names its temporary files `.tmp-…`, while F-016 asks for `.cc-tmp-`. Both begin with `.`, so readers skip either, but `store`'s `PutNew` uses `.cc-tmp-`.

The system calls: the Linux and macOS calls are in `golang.org/x/sys/unix` and the Windows call in `golang.org/x/sys/windows`. The repository requires `golang.org/x/sys` today only indirectly (for `x/sys/cpu`), and `docs/dependencies.md` says its exit plan is to "copy the few calls needed into internal/platform" once CloudCrypt calls it. This draft recommends importing `x/sys/unix` and `x/sys/windows` directly at the version already pinned, instead of copying [judgement: on macOS, `renamex_np` is a C-library call that `x/sys/unix` reaches through small assembly stubs [recall], so copying it means copying assembly; a direct import keeps that code reviewed upstream]. That changes the exit plan, so the same change would update `docs/dependencies.md` and add lines to `internal/archtest/edges.txt` (design 11.5 allows `golang.org/x/sys`). Neither file is changed here. This answers the design's question "hard link or exclusive rename": exclusive rename first on every system, and a hard link as the fallback on Linux and macOS.

### Chunk sizes

- **F-158** Chunk boundaries are not part of the format. A reader accepts any chunk of 1 byte to 16 MiB (F-092). The chunker's sizes change only how well content dedups, not whether vaults can be read.

The chunker's sizes stay provisional at 256 KiB minimum, 1 MiB average and 4 MiB maximum [judgement, design 6.4] until they are accepted (decision 23 in section 12). The average must be a power of two: the splitter cuts where the low log2(average) bits of the gear hash are zero, and refuses any other average. The average is the cut interval once a chunk passes the minimum, not the mean chunk: the mean is about the minimum plus the average, cut short by the maximum, measured at 1.16 MiB on random content and 1.49 MiB on text (M1, 2026-12-08). Equal chunker numbers on every device give the best dedup, so the numbers are fixed before the freeze; devices dedup together only if they also use the same gear table and cut test, which a test pins (`TestChunkerGolden`).

M1's measurement (2026-12-08, one machine, Go 1.26.0) [repo: the measurement's own output]: over 11,469 small files (121 MiB of Go sources), every size set from 64 KiB/256 KiB/1 MiB to the predecessor's 2 MiB/8 MiB/16 MiB stored nearly every file as one chunk and deduplicated the same 2.98 MiB, all from whole duplicate files. On 64 MiB files with one small edit, the provisional sizes re-upload about 1.7 to 2.9 MiB per edit, and the predecessor's about 8 to 16 MiB; 128 KiB/512 KiB/2 MiB halves the re-upload but also halves the largest file one record can list (about 16,000 chunks per record, design 6.4) until chunk-list indirection exists. The recommendation is to keep 256 KiB, 1 MiB and 4 MiB [judgement], and to revisit 128 KiB/512 KiB/2 MiB if chunk-list indirection lands before the freeze.

## 11. What this specification leaves to later milestones

- **Merge, heads and conflicts (M2).** How records combine into a tree: heads, collapsing equal heads, the conflict winner by (written time, version id), orphans and `Recovered`, cycles, collision keys and suffixes (design 6.5, 7.1). The independent decoder's check in M1 is therefore the record listing of F-180, not a tree.
  *(Note beside the original, 2026-12-09, by the main Claude session: M2 design 11.1 and decision M2-D1. Specified in draft 5: F-199 to F-210 (section 7) and the tree listing of F-211 (section 9), which the independent decoder renders from M2's tree slice on. Conflict-copy names stay the mirror's (M3).)*
- **Commits too large for one segment (M2).** How a commit whose records or inline chunks would pass F-117 is split across segments while staying all or nothing. Until M2 decides, an encoder refuses it (F-177).
  *(Note beside the original, 2026-12-09, by the main Claude session: M2 design decision M2-D15. M2's answer is that no commit is split: one commit is one segment, a batch too large for one is refused before anything is written, and the caller splits it into smaller commits, each a valid tree (F-232). A format mechanism that made several segments one commit would need a new must-understand record, vectors and rules, for no case the M2 design needs.)*
- **Acceptance of segments under retired keys (M2 and M7).** Which segments a `cutoff` block accepts, refuses or leaves waiting; the hold while a newer key file is unread and reading `keys/` before segments in each refresh (R7-4, R7-10); the reversal rows 24 to 27. This acceptance filter runs before the read-only rule, the fresh-tag rule and the fork and withholding checks, and the segments it refuses are inert (F-185, R7-21). Which key files' `cutoff` blocks count is fixed here by F-167, F-069 and F-190; M7's design restates the whole mechanism under R7-1 and on, and closes the older gap R7-6 names, a key file for an old key with a very high `fileGen` that arrives before the device has seen the newer key file.
  *(Note beside the original, 2026-12-09, by the main Claude session: M2 design 11.1 and section 7. Specified in draft 5, the reader side: F-212 to F-215 and F-220 to F-226 (section 4) and F-216 to F-219, F-234 and F-235 (section 6), with F-185 pointing to them. Still M7's: the writer side, the way out of a gap that never fills (R7-3), the old high-`fileGen` gap above, a `cutoff` block planted by a holder of the current key before a replacement (M2 design 7.1), and letting `replace-key` write while F-189 or F-036 stops other writes (M2R-32).)*
- **Local state (M2, M3).** The seen-segment set, the vault-folder sentinel, the merged-tree cache, the list of segments this device sealed, and what is kept about refused segments. They are device-local files with their own schema versions (design 8.6), not vault format.
  *(Note beside the original, 2026-12-09, by the main Claude session: M2 design section 6. Draft 5 states what that state must do, not its bytes: the seen set and sentinel (F-222), the record of own segments (F-228), the facts kept about refused segments (F-218) and withholding (F-233). The files themselves stay device-local, with their own schema (M2 design 6.1); the mirror's state is M3's.)*
- **Garbage collection and checkpoints (M8).** Temporary files a crash leaves (F-016): no process owns them after a restart, so F-022 lets no writer remove them; M8's garbage collection may remove a name beginning with `.cc-tmp-` whose modification time is more than 24 hours old [judgement], and readers skip them meanwhile. The `intent` and `checkpoint` records, how a deliberate removal is recorded so the sentinel accepts it, the sweeper, and keeping cutoff chains checkable when pruning (R7-33).
- **Reserved items.** The sharing slot kind and the author signature field (design 6.5). Chunk-list indirection for files whose list would not fit in one record (design 6.4). Padding: none in the alpha (design 6.7; see the residual in section 12).
- **The upgrade rule after the freeze.** Who may write after a format step, using `raise-min-writer`, is a freeze gate (design 6.8, decision 10).
- **Measurements (M1, M2).** Chunk sizes; the segment budget and start-up time (design 6.4, Condition 13).

## 12. Decisions for review

These are this draft's own choices where the design was silent or worded otherwise. Each is open until the main session or the owner accepts it.

1. **The `keycheck` block binds every earlier byte of the key file**, not only the header (F-072). Without it, anyone could add or remove a `cutoff` block in a copy of a key file.
2. **The recovery slot has its own 16-byte salt** (F-061), since it is copied unchanged between files with different file salts.
3. **`cutoff` blocks carry their own sealing key id and salt** and are copied byte for byte (F-066, F-069); their associated data binds the vault id and the sealing key id, not a header.
4. **Associated data is always a label then fixed-length bindings**, and the pack frame's gains the label `cc0/ad/frame` in front of the chunk id (F-048 to F-050).
5. **The password is NFC-normalised UTF-8** before Argon2id, and the Argon2id output is the slot key with no HKDF step (F-043, F-044), with the Unicode-table residual stated in F-044.
6. **Names may hold invalid UTF-8 bytes** (F-132, F-133), following `internal/names`.
   *(Note beside the original, 2026-12-09, by the main Claude session: accepted on 2026-12-09, because M2's merge rests on it: names are used as stored, and the collision key keeps stray bytes in place (F-209) (M2 design M2-D1, condition M2R-47).)*
7. **A segment with an unknown must-understand item is held whole**, not partly merged (F-036).
8. **The version id hashes the whole encoded record**, and each record carries its own written time (F-128, F-129).
   *(Note beside the original, 2026-12-09, by the main Claude session: accepted on 2026-12-09, because M2's merge rests on it: versions are one by version id, and ordered by written time and version id (F-199, F-205) (M2 design M2-D1, M2-D2).)*
9. **The test-vector seam**: one random-source type in `seal`, with a `TestOnly` deterministic constructor, covering recovery keys too; times passed to encoders as parameters (section 9, F-151, F-179).
10. **The recovery key's details**: Crockford base 32, the raw first 20 bits of the vault id as fingerprint, Luhn mod 32 as the check, and the check order of F-181 (section 8).
11. **Version numbers**: format major 0, minor 1, levels start at 1; `fileGen` starts at 0 and stays below 2^63 (F-026, F-054, F-166).
12. **`PutNew`**: exclusive rename first, hard link as the Unix fallback, refuse otherwise; no folder flush on Windows (F-154 to F-157, F-182, F-183).
13. **Caps not in the design**: key file 4 MiB, 1,024 history entries and retired ids, 16,384 runs, 256 `cutoff` blocks, 65,536 footer entries, 16 MiB per chunk, 1,024-byte names, 64-byte labels, 1,024 seen entries, 4,096 inline chunks, 256 base ids, 16 features of 32 bytes each.
    *(Note beside the original, 2026-12-09, by the main Claude session: the cap of 256 base ids accepted on 2026-12-09, because M2's merge rests on it: it bounds the version that ends a void node and the bases a commit widens (F-203, F-230) (M2 design M2-D1, condition M2R-47). The other caps of this decision stay open, among them the key file's 4 MiB, which F-086 leaves to M7.)*
14. **Field order in the key file header**: fixed fields first, feature lists last.
15. **Must-understand bits on fields and key-file blocks**, not only on record kinds (F-035), with a known number written with the wrong bit made malformed (F-173, F-174).
16. **The associated data of the `history` block, the pack footer and the segment block bind the header's hash** (F-048); the design states none for them.
17. **The root folder's id is 16 zero bytes** (F-125).
    *(Note beside the original, 2026-12-09, by the main Claude session: accepted on 2026-12-09, because M2's merge rests on it: a parent id of 16 zero bytes places a node in the root (F-207) (M2 design M2-D1).)*
18. **`discard` carries a node id**, and **`move` inherits the size, modified time and executable bit** as well as the chunk list (section 7).
    *(Note beside the original, 2026-12-09, by the main Claude session: accepted on 2026-12-09, because M2's merge rests on it: a discard applies only to its own node's versions (F-203), and a move takes its attributes from its base (F-202) (M2 design M2-D1).)*
19. **A key file of another format minor refuses that file, not the vault**, unless no key file of the build's minor can be authenticated (F-027, F-164, F-165); packs and segments of another minor are refused one by one (F-028). Design 6.8 says a build refuses "a vault" of another minor; this draft narrows that so a planted file stops writing, not reading, as design 6.3 states for planted key files.
20. **Which key files count**: R7-6's sentence is made a rule, with the check that a history entry's key really authenticates the key file it supersedes (F-167); copy-forward takes its sources from the current key's files only, copies each distinct block once, and keeps blocks in hash order (F-069, F-169, F-170); a retired key is in the same file's history and no newer than the sealing key (F-168).
21. **The independent decoder's M1 output is a record listing** (F-180), not a tree, because tree building is M2's.
22. **`golang.org/x/sys` imported directly** for the create-only rename, not copied, which changes the exit plan in `docs/dependencies.md` (section 10).
23. **Chunk sizes**: keep 256 KiB, 1 MiB and 4 MiB as measured in M1 (section 10, "Chunk sizes").
24. **Windows cloud placeholders (open).** Go 1.23 and later report a file carrying any reparse point other than a symbolic link, an AF_UNIX socket or a deduplicated file as irregular [repo: Go 1.26's `os/types_windows.go`], and F-017 considers only regular files. If OneDrive's files carry their cloud-files reparse tags as CloudCrypt sees them [recall, unchecked], a OneDrive vault on Windows would list as empty. The candidate rule: on Windows, a file whose only reparse point is a cloud-files placeholder (not a name surrogate) counts as regular, and one that cannot be read yet is not delivered (F-018). It is to be checked on a real OneDrive folder, at the latest in M6's drill, before it is adopted.
    *(Note beside the original, 2026-12-09, by the main Claude session: M2 design condition M2R-27. M2 also rests on this decision: the sentinel's 24-hour grace for a seen segment that is present but not delivered (F-222) spares OneDrive's online-only files only if they list as regular files. If they list as irregular files, F-017 does not consider them, so an evicted seen segment counts as missing, the device turns report-only at once, and accepting the folder would drop its versions. Still open.)*
25. **Rules for `internal/seal`'s own interface** (F-192 to F-194), so that each test of `internal/seal` checks a rule, as design 11.1 asks. The alternative is a line "Rules: none, <reason>." that the coverage test would accept only with a reason; that would loosen design 11.1's gate, so it is the owner's call.
26. **(open) Links and letter case for `keys/`, `packs/` and `log/`.** F-011 and F-017 do not say whether these three folders may be links, or how their names match on a disk that ignores case. `doctor` matches the names byte for byte and never follows a link in their place; the folder store (`store.Folder`) follows a link there, and on such a disk reads `KEYS/` as `keys/`. The candidate rule: the three names match byte for byte on every system and are never links, so every device gives the same answer, and the store's reader and writer change with it. It is to be decided before M2's engine reads and writes through the store.
    *(Note beside the original, 2026-12-09, by the main Claude session: decided by F-198, exact names and never links (M2 design 10.1, accepted by the M2 delta check, `docs/review-m2-design.md`, with its condition M2R-31).)*
27. **(open) Names that systems and tools write into folders.** `Icon` followed by a carriage return (macOS), and `desktop.ini` and `Thumbs.db` (Windows), are considered by readers today: `doctor` lists one in `keys/` as damaged, which also stops F-186's refusal. Skipping them would widen what readers ignore, which needs the owner's decision.
    *(Note beside the original, 2026-12-09, by the main Claude session: still open. The M2 design (10.2) recommends skipping exactly these names in `keys/` and the shard folders and listing them as notes, and asks the owner (its 13.2, question 4). Rule number F-236 is reserved for that rule and is added only if the owner agrees.)*
28. **A key replacement draws a new recovery key** (F-070): no device keeps the old one to seal the new vault key under.
29. **Key files of an equal `fileGen` are tried in ascending order of object id, and the copies of one object once** (F-077), so the 8-file cap cuts the same files on every device and in `doctor`.
30. **F-120 yields to F-037**: the body of a record of an unknown kind is opaque, so its field tags are never read (F-120, F-180).
    *(Note beside the original, 2026-12-09, by the main Claude session: accepted on 2026-12-09, because M2's merge rests on it: a record of an unknown optional kind reaches the merge only to be ignored (F-199) (M2 design M2-D1).)*
31. **The listing reports decoding, not merging** (F-180): the acceptance filter does not apply to it, and a golden vault holds no held segment and no chunk that cannot be resolved.
32. **`doctor`'s refusal of a vault of another build** (F-186) counts key files refused by F-030 as well as by F-027, but not one of another format major (F-025), whose minor it never reads.

### Residuals this draft states

- **A `cutoff` block's length reveals counts.** Its sealed length is 2 + 16r + 4 + 60n + 40 bytes for r retired keys and n runs, so a key file's size tells the storage provider how many runs it holds, which is about the number of device tags the replacing device had merged, and how many keys are retired. A segment's seen list (24 bytes per entry) shows the same count, with more noise, through segment sizes. Design 6.7 says the format "does not reveal how many devices there are"; that sentence needs this residual beside it once a key has been replaced. This draft does not pad, as design 6.7 chose for the alpha; padding to a fixed bucket (for example the next power of two in entries, with padding readers check is zero) is the option if the owner wants the claim to hold.
- **Passwords and Unicode tables.** Stated in F-044.
- **`doctor` and a folder that changes while it reads.** `doctor` reaches every entry through the one vault folder by its path, so a folder swapped for a link to another folder of the vault during its walk can make it read a file of that other folder under the swapped folder's name. It never leaves the vault folder, never waits (F-195) and never writes, and a second run shows the folder as it is. The path given as the vault folder is checked to be a folder before it is opened; a named pipe swapped in for it between the check and the open would make `doctor` wait, which only someone who can change the folder's own parent can do.

## 13. Change log

- **2026-12-08, draft 1.** First draft, drafted by an agent for the main Claude session. Covers conventions, versioning, keys and associated data, the key file with the `cutoff` block (no `rekey` record), packs, segments with inline chunks, records, the recovery key's displayed form, test vectors and M1's four decisions. Not yet re-checked; the re-check of the 2026-12-08 correction notes that the design says runs with M1's format spec has not run.
- **2026-12-08, draft 2.** By the same agent, applying the findings that reviewers and a skeptic confirmed against draft 1:
  - **Cutoff copy-forward.** R7-6's sentence made a rule, F-167 (superseded key files), with a check of the history entry's key; F-069 rewritten to name its sources and copy each distinct block once; new F-168 (retired-key limits), F-169 (block order, no duplicates), F-170 (the writer checks blocks before copying), F-166 (`fileGen` below 2^63); F-031, F-054, F-081 and F-085 now exclude superseded files.
  - **Versioning.** F-027 now refuses the key file, not the vault; new F-164 (when the whole vault is refused) and F-165 (another minor stops writing); F-027 and F-028 marked [judgement].
  - **Refusal and delivery.** F-008 split: new F-159 (no panic) and F-160 (bounded memory). New F-161 (the order of classification), F-162 (misnamed files remembered only by object id), F-163 (a short read in a pack is "not delivered"); F-020 rewritten, and "ignored" folded into "malformed".
  - **Records.** F-037 extended: unknown bodies and values are opaque. New F-172 (required and forbidden fields, value lengths and values), F-173 and F-174 (known numbers with the wrong must-understand bit), F-175 (tags 0x7F and 0xFF), F-176 (location 0x03), F-184 (`raise-min-writer` level at most the writer level), F-185 (refused segments are inert). F-121 limited to known kinds; F-127 bounds the offset; F-101 bounds the writer level by the header's minor.
  - **Writers.** New F-177 (encoders refuse what readers would refuse); F-097 and F-109 now respect the count caps.
  - **Vectors.** New F-179 (times are parameters), F-180 (the listing format), F-178 (fuzz targets); F-149 and F-153 rewritten with named vectors and input names; F-151 covers recovery keys.
  - **Other.** F-043 and F-046 cite their constructions and list Argon2id's inputs; F-044 states the Unicode residual; F-049 reworded so it is true; F-084 counts only files a reader would consider; new F-171 (foreign vault ids), F-181 (recovery-key check order); F-146 rewritten per key file; F-155 split, with new F-182 (folder flush per system) and F-183 (shard-folder parent); F-093 and F-100 restated as checkable conditions; F-097's 16 MiB target moved to text; unmarked additions marked [judgement] and listed as decisions 15 to 22; the `cutoff` length residual stated; the `Seal` comment and the `x/sys` choice added to sections 3 and 10.
  - **Retired numbers.** F-112 (inline chunks have no frame) and F-130 (the meaning of each kind) are no longer rules; their text is kept as explanation in sections 6 and 7. Their numbers are not reused. No other rule was renumbered.

- **2026-12-08, draft 3.** By the M1 fix-up agent, after the M1 code was built against draft 2 and reviewed. Each change below comes from a builder's or a reviewer's report, and the code and its tests follow it. No rule was renumbered or retired.
  - F-004: notes that the 2^63 clause cannot fire on its own.
  - F-006: the cap is checked before the bytes that remain, so a length above both is too large.
  - F-008: a length or count above a cap is too large even where a rule says "anything else is malformed"; running out of bytes is malformed with an end-of-input reason, which a reader may class as not delivered.
  - F-160: made testable: at most 16 times the capped size [judgement], with the M1 measurement.
  - F-161: step 3 fixes the order of the common header's checks, shared by key files, packs and segments (the key-file reader now checks `minReader` before the minor).
  - F-017: defines a shard folder.
  - F-033: an over-cap list or name is too large.
  - F-034: `cutoff` never appears in the optional list.
  - F-120 and F-121: "field tags 0x00 and 0x80 are invalid" moved from F-121 to F-120, so it holds in every record.
  - F-046: test-vector nonces come from the stream of F-151.
  - Section 3: the key table and the list of `internal/seal` changes record that M1 made all five changes.
  - F-056: a body length past the end is malformed however large it is.
  - F-062: a writer that copies the recovery slot checks that it wraps the same vault key.
  - F-170: a copied `cutoff` block is opened again under the new file's keys and vault id before it is checked.
  - F-074: step 2 follows F-161's order; step 3 lists every body-size check made before any key work.
  - F-077: states the residual of planted costly key files [judgement].
  - F-103: sequence number 0 is malformed.
  - F-107: an encoder refuses a label that is not UTF-8.
  - F-108: no all-zero tag in the seen list.
  - F-113: made a writer obligation that encoders check.
  - F-115: the record cap of F-119 is checked before "runs past the end".
  - F-127: inline chunk-list entries (0x02, 0x03) are capped at 1 MiB, too large above.
  - F-163: defines a short read of a frame.
  - F-140: states the residual that a swap of `0` and `Z` goes uncaught.
  - F-143: a line ending refuses the input; a caller strips it first.
  - F-145: applies only when there is a first character.
  - F-151: the counter is big-endian, and an all-zero id draw is drawn again.
  - Section 9, the seam paragraph: the `TestOnly` constructor takes the vector name, not a seed.
  - F-182: names `platform.WriteFileAtomic`, not `platform.SyncDir`, as the one that ignores the three errors, and states the Windows write-through limit [recall].
  - F-183: covers folders that exist but were never flushed into their parent, and states the Windows gap.
  - F-156: the equal-bytes retry flushes the final folder.
  - F-157 and section 10's table: the hard-link fallback is Linux and macOS only, and the table lists the errors that select the fallback or mean F-157.
  - Section 10, "Chunk sizes": a power-of-two average is required, the average is defined, and M1's measurement and recommendation are recorded.
  - Section 11: what happens to temporary files a crash leaves.
  - Section 12: decisions 23 (chunk sizes) and 24 (Windows cloud placeholders, open).

- **2026-12-09, draft 4.** By the M1 fixer agent, after the test vectors, the independent decoder and `doctor` were built against draft 3 and reviewed in the second part of the M1 adversarial pass (`docs/review-m1-adversarial.md`, Part 2). Each change below comes from the report named in brackets; the code and its tests follow it. No rule was renumbered or retired; F-186 to F-197 are new.
  - Opening paragraph and "Sources and limits": the draft number and date, and the vectors now exist [the rule-coverage, vectors, independent-decoder and `doctor` builders, the cross-check and the record writer].
  - "How to read this document": the Rules bullet describes the coverage gate as built, and says that a rule is a bullet that begins with its bold number [rule-coverage builder; vectors and decoder review, ADV-08].
  - F-005: only its testable statement stays a rule; the cross-references move to text [rule-coverage builder].
  - F-008: a misnamed file's end-of-input refusal stays malformed [`doctor` builder].
  - F-011: a missing `packs/` or `log/` folder reads as empty [independent-decoder builder].
  - F-015: when a key file's name fits its pattern [independent-decoder builder; `doctor` review, DOC-07].
  - F-018, split: F-018 keeps the classification and says what `doctor` lists; new F-188 holds the retry and the 24 hours, which need local state [`doctor` builder; rule-coverage builder].
  - F-021: which copy `doctor` treats as the object [`doctor` builder].
  - F-031, split: new F-189 holds the effective minWriter [rule-coverage builder].
  - F-033: applied before F-032 [independent-decoder builder].
  - F-040: an all-zero salt of up to 64 bytes gives the key of the empty salt [vectors and decoder review].
  - F-042, split: new F-187 holds the "waiting" half [rule-coverage builder].
  - F-046: names the library that implements the construction [independent-decoder builder].
  - F-048: the `cutoff` row names whose vault id it binds [independent-decoder builder].
  - F-049: defines a fresh salt [vectors and decoder review, ADV-02].
  - F-058: the order in which a block is classified [independent-decoder builder].
  - F-064: a history entry's key generation is that key's own [cross-check].
  - F-068: a run's device tag is not all zero [independent-decoder builder].
  - F-069, split: new F-190 holds the choice of sources [rule-coverage builder].
  - F-070: a key replacement draws a new recovery key [independent-decoder builder; cross-check].
  - F-076: `doctor` lists a refused password slot as a note [`doctor` builder].
  - F-077: the order among files of an equal `fileGen`, and copies tried once [`doctor` builder].
  - F-083, split: new F-191 holds the Locked text [rule-coverage builder].
  - F-108, split: new F-197 holds the writer's duty, which no reader can check [cross-check].
  - F-109: it is the commit path's choice [vectors and decoder review, ADV-10].
  - F-120 and the opening of section 7: the body of an unknown kind is opaque, as F-037 says [independent-decoder builder; cross-check].
  - F-127: "entries are in file order" moves to text [independent-decoder builder].
  - F-136, F-167, F-171, section 7's explanation and section 11: cross-references follow the splits.
  - F-148: names the command and its flag and what the check reports; `make vectors` also rewrites `doctor`'s golden report [vectors builder; vectors and decoder review, ADV-13].
  - F-149: `TestVectors` reads the table and the input names from this document; the line form of the `.txt` files [vectors builder; independent-decoder builder; vectors and decoder review, ADV-07].
  - F-150: names the test floor [independent-decoder builder; cross-check].
  - F-151: each vector's generator fixes its content and order of draws, and a test recomputes every vector that is not a vault [vectors builder; vectors and decoder review, ADV-03].
  - F-153: all three golden vaults, their password slots too, and a test of the decoder's imports [cross-check; independent-decoder builder; vectors and decoder review, ADV-04].
  - F-164, split: new F-186 holds `doctor`'s offline refusal; F-164 keeps the unlock flow's [vectors and decoder review; `doctor` builder].
  - F-171: what `doctor` shows of vault ids [`doctor` builder].
  - F-179: modified times, the order of the vectors' clock, and its two numbers [vectors builder; cross-check].
  - F-180: decoding, not merging; defined kinds; values as stored; distinct chunk ids; plain lengths; golden vaults resolve fully [independent-decoder builder; vectors builder].
  - New F-192 to F-194: the interface of `internal/seal`, which four of its tests check [rule-coverage builder; vectors and decoder review, ADV-06].
  - New F-195: a reader never waits on a named pipe [`doctor` review, DOC-01].
  - New F-196: `doctor` keeps no file's bytes [`doctor` review, DOC-02].
  - Section 9: the table names every output file and states each vector's inputs; the input suffixes; the decoder's checks besides the listing [vectors builder; independent-decoder builder; cross-check].
  - Section 12: decisions 25 to 32, of which 26 and 27 are open, and the residual of `doctor` and a changing folder [rule-coverage builder; `doctor` builder; `doctor` review].

- **2026-12-09, draft 5.** Drafted by an agent for the main Claude session, from the M2 milestone design (`docs/design-m2-tree-and-commit.md`) as corrected by the dated notes of its 10-lens delta check (`docs/review-m2-design.md`), for M2's first slice. No rule was renumbered or retired; F-198 to F-235 are new. F-236 is reserved for the rule of decision 27, which waits for the owner (M2 design 10.2; its 13.2, question 4).
  - Opening paragraph, "How to read this document" (how the M2 design is cited) and "Sources and limits".
  - New F-198, in section 1's new "Finding the three folders (M2)": exact names, never links; it decides decision 26 [M2 design 10.1; M2R-31].
  - New F-199 to F-210, in section 7's new "How records combine into a tree (M2)": versions, counted bases, heads, moves, discards and void nodes, groups, the winner and conflict heads, node states and folders kept for their children, placement and orphan roots, cycles, names in one folder with the collision key in this document's own words, and `Recovered` [M2 design 3.3; M2R-2, M2R-4, M2R-22, M2R-37].
  - New F-211, in section 9's new "The tree listing (M2)": the tree listing the independent decoder writes; the vector table changes with the vectors, in M2's tree slice [M2 design 3.4, 11.1; M2R-2, M2R-37].
  - New F-212 to F-215 and F-221, in section 4's new "The keys a device holds (M2)"; F-220, F-223 and F-224, in "Locked, the merge hold and an older vault (M2)"; F-225 and F-226, in "Setting aside and accepting the folder (M2)" [M2 design 5.2, 5.3, 7.1, 7.2, 7.6, 7.7; M2R-5 to M2R-9, M2R-14, M2R-21, M2R-26, M2R-33, M2R-36].
  - New F-216 to F-219, F-234 and F-235, in section 6's new "The acceptance filter (M2)"; F-222 and F-233, in "The seen set, report-only and withholding (M2)"; F-227 to F-232, in "Commits (M2)" [M2 design 4, 5.5.1, 5.6, 5.7, 7.3, 7.5; M2R-3, M2R-4, M2R-8, M2R-13, M2R-22, M2R-23, M2R-26, M2R-28, M2R-30, M2R-45].
  - F-102, amended in place: when a device adopts a fresh tag is now F-228's rule, at any sequence number; a note beside it keeps the original sentence [M2-D16; M2R-59].
  - F-176, amended in place: "refused" is a decoder's refusal (F-008), and a segment the acceptance filter refused resolves entries (F-235); a note keeps the original [M2-D30].
  - F-185, amended in place: a segment is admitted by F-214 and F-216 and inert when F-218 refuses it; a note keeps the original [M2-D24].
  - F-084, amended in place: the rule is the refusal by whatever creates a vault, which M2's engine builds; the offer to join is now explanation, the setup command's (M4); a note keeps the original [M2 design 1.3, 11.3].
  - Notes beside F-008 and F-036 [M2-D31], F-015 [M2-D71], F-054 [M2R-35], F-156 [M2R-35, M2-D71] and F-165 [M2-D32], and beside the explanations that left the reader side of the `cutoff` block, commits too large for one segment, and how records combine to M2 (sections 4, 6 and 7) [M2 design 11.1; M2-D1, M2-D15]. No note beside F-096 or F-114: condition M2R-1 withdrew them, and dedup checks those rules as written.
  - Section 11: notes beside the merge, the commits too large for one segment [M2-D15], the acceptance and the local-state bullets, saying what draft 5 specifies and what stays later.
  - Section 12: decisions 6, 8, 17, 18 and 30, and decision 13's cap of 256 base ids, accepted by the main Claude session on 2026-12-09, because M2's merge rests on them [M2-D1, M2-D2; M2R-47]; decision 26 decided by F-198; notes beside decision 24 [M2R-27] and decision 27, which both stay open.
  - Owner answers these rules wait for: the text of F-213 to F-220 and F-224, question 3 of the M2 design; F-206, its question 2; F-222's 24-hour grace, its question 5 [M2R-16, M2R-19].
  - `ci/rules-later.txt`: one line for each of F-199 to F-235, naming M2 and the slice whose tests bring the rule; none for F-198, which the store's tests in M2's first slice cite; F-084 and F-164 move from M4 to M2 [M2 design 1.3, 11.3, 12; M2R-15].
  - After the adversarial review of M2's slice 1, on 2026-12-09, by the main Claude session; each change names the review's finding:
    - F-209: the insertion of U+034F states the rule the norm package applies, which also counts as non-starters the characters NFC can join to the one before (NFC_Quick_Check Maybe) and decides on the characters before any reordering, and no longer calls it UAX #15's Stream-Safe Text Process. A test file kept outside the repository implements F-209 from its text alone and gave the same key as `names.CollisionKey` under Go 1.26 on every code point (surrogates as their three stray bytes) before 30 and before 31 U+0301, alone, and inside two runs of marks, and on 300,000 random strings that mix such characters with long runs of marks and stray bytes; each of four wrong readings (UAX #15's non-starters, insertion after reordering, a count of 0 after an insertion, a limit of 31) gave a different key on some of the same inputs [spec/f209-cgj-insertion-not-uax15].
    - F-198: an entry of the exact name that is not a folder is not that folder either [spec/f198-non-folder-entry-not-covered].
    - F-213 and F-223: an unlocker is also tried on the device's stored copies of its current keys' key files that left the folder, and one that opens only such a copy opens the vault as an older vault; F-226 says that such copies count [spec/f213-stored-copies-not-counted].
    - F-226: the refusal of M2R-5 applies only when what the device keeps about key files must be rebuilt [spec/f226-m2r5-refusal-not-limited-to-damaged-anchors].
    - F-229: the heads compared are those of each node the batch changes, never of a parent [spec/f229-parents-not-excluded].
    - F-230: the discarded heads of M2R-22 widen the base of every `put` or `delete`, in a sentence of their own, and the `delete` of M2R-4 needs a kept head and keeps to the 256 base ids [spec/f230-discarded-heads-only-with-group-base].
    - F-232: the estimate counts the record of every change, and the discards F-230 adds for a `move` or a `discard` [spec/f232-estimate-counts-only-file-records].
    - F-233: a segment held under F-036 or by the merge hold counts as delivered [spec/f233-held-segments-not-delivered].
    - F-222: report-only lasts while either of its causes holds [spec/f222-report-only-end-ignores-vault-id-cause].
    - F-084: the offer to join leaves the rule's list item and follows it as explanation [spec/f084-offer-to-join-still-in-rule].
    - F-216, F-220 and F-230: [judgement] on the inconsistent run, the hold's two extra triggers, and the clauses of M2R-22 and M2R-28 [spec/missing-judgement-labels].
    - Section 12 and section 7's opening: decision 13 is accepted for its cap of 256 base ids only, and the entry above says so [spec/decision-13-accepted-as-a-whole].
    - `ci/rules-later.txt`: a comment above the lines of F-222 to F-226 says that the slice-4 tests they name cite those rules only in the slice that removes each line [spec/rules-later-lines-name-tests-that-cannot-cite].

- **2026-12-09, draft 6.** By an agent for the main Claude session, for M2's slice 2, the tree, from the M2 tree layout (`docs/design-m2-tree-layout.md`): its decision L-4 and its review's condition LR-6, as the notes beside M2 design 3.3 steps 2 and 3 apply them. No rule was renumbered or retired, and none is new.
  - F-200, amended in place: only a refused version of a version's own node replaces a base; a base that names a refused version of another node is not replaced and never counts; a note beside it keeps the draft 5 sentence [LR-6].
  - F-202, amended in place: a move whose chain reaches an id that is not a version of its own node, whether no record has it or it is another node's version, is a version whose content is waiting, and only a chain that reaches a `delete` makes a move no version; a note beside it keeps the draft 5 sentences [L-4].
  - Opening paragraph and "Sources and limits": the draft number, and what was read for draft 6.
  - `ci/rules-later.txt`: the lines of F-199, F-201, F-204 and F-205 leave it, since tests of `internal/tree` now cite them. Those of F-200, F-202 and F-203 stay, with their reasons brought up to date: the tree's tests check their merge, and none yet checks the records each says `doctor` lists.
  - `ci/rules-later.txt`, in the slice's second part: the lines of F-206, F-208 and F-210 leave it, since tests of `internal/tree` now cite them (`TestMergeKeptForChildren`, `TestMergeCycles`, `TestMergeRecovered`). Those of F-207, F-209 and F-211 stay, with their reasons brought up to date: the tree's tests check placement, names and the listing's form, and none yet checks the engine's orphan clock or the records F-207 says `doctor` lists, the collision key from F-209's own words, or the vault vectors' `expected-tree.txt` and the independent decoder's tree. No rule's text changed.

## Sources and limits

- **Read for draft 1:** the design's sections 0, 5.3, 6.1 to 6.9, 7.1, 8.1 to 8.5 (with the revision 7 notes, the correction beside 8.5 and its follow-ups), 11.1 to 11.5 and 12 (M1 in detail), with every note beside them; part B of review addendum 4 (R7-1 to R7-36, RC-1 to RC-8); `internal/seal` (`doc.go`, `aead.go`, `derive.go`, `password.go`); `internal/names` (`doc.go`, `names.go`); the `TestOnly` rule's comment in `internal/archtest`; `internal/archtest/edges.txt`; the `Makefile`'s `vectors` target.
- **Read again for draft 2:** the reviewers' confirmed findings; the design's R7-6 note beside 8.5 and the "Refused segments are inert" note; the comment on `Seal` in `internal/seal/aead.go`; `platform.SyncDir` and the temporary prefix in `internal/platform/atomic.go`; the `golang.org/x/sys` row of `docs/dependencies.md`.
- **Read for draft 3:** the M1 builders' and reviewers' reports and the code in `internal/wire`, `internal/format`, `internal/seal`, `internal/store`, `internal/platform` and `internal/engine` they describe; Go 1.26's `os/types_windows.go` for decision 24.
- **Read for draft 4:** the reports of the M1 vectors, independent-decoder, cross-check, `doctor` and rule-coverage builders and of the two reviewers of Part 2 of the M1 adversarial pass; the code and tests they name; Go 1.26's `os/root_unix.go`, `os/root_openat.go` and `os/file_unix.go` for F-195.
- **Read for draft 5:** the M2 design in full with every dated note; its delta check, `docs/review-m2-design.md`, in full; the main design's 6.5, 6.6, 7.1 and 8.5 to 8.6 with their notes; `CONTRIBUTING.md`; `ci/rules-later.txt` and `internal/archtest/rules_test.go`; the parsers of this document in `internal/format/vectors_test.go` and `internal/specdecoder/selfcheck_test.go`; `internal/names/names.go` for the collision key; the vendored `golang.org/x/text/unicode/norm` (its stream-safe limit and table build tags) and Go 1.26.0's `unicode.SimpleFold` and `unicode.Version`. The collision-key examples of F-209 were computed with `names.CollisionKey` itself, through a test file kept outside the repository. After the slice 1 review: the slice 1 review's findings; the M2 design's 4.2, 4.6, 5.2, 5.6, 7.3, 7.6, 7.7 and 10.1 with their notes; the store's `lookKind`, `CheckLayout`, `List` and `PutNew`; the norm package's `streamSafe`, its iterator and `decomposeSegment`, and its table generator, `maketables.go` of x/text v0.44.0, which `vendor/` leaves out; UAX #15 revision 58, section 13. Not checked for draft 5: Go 1.27's `unicode` tables, the norm package's Unicode 17.0.0 tables (Go 1.26 cannot build them), and whether `unicode.SimpleFold`'s classes equal CaseFolding.txt's simple folding everywhere [recall].
- **Read for draft 6:** the M2 tree layout (`docs/design-m2-tree-layout.md`) in full, its review record and every dated note in it; the M2 design's 3.1 to 3.7, 11.4, 11.5 and 12 with their dated notes; rules F-199 to F-211 of draft 5; `docs/review-m2-slices.md`; `ci/rules-later.txt` and `internal/archtest/rules_test.go`. The two amended rules are what the tests of `internal/tree` in the same change check (`TestMergeCountedBases`, `TestMergeMoves`, `TestMergeMoveBaseOtherNode`). Not checked for draft 6: the independent decoder's tree, which follows both rules but is not written yet (M2 design 11.1).
- **Not checked:** every [recall] fact, in particular RFC 5869's empty-salt default, RFC 9106 and Argon2id's version number in Go, draft-irtf-cfrg-xchacha-03 and RFC 8439 as the references for XChaCha20-Poly1305, Crockford's alphabet as published, the Luhn mod N properties, Go's `binary.Uvarint` on non-minimal input, each operating system's create-only rename, Go's folder `Sync` on Windows, and how `x/sys/unix` reaches `renamex_np`. Draft 3 had tests for most rules but no vector. Draft 4: every rule is cited by a test or listed in `ci/rules-later.txt`, and the vectors exist (F-148 to F-153); they have run on macOS only, not yet on CI's Linux and Windows runners.
