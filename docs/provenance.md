# Provenance of code copied from the predecessor

CloudCrypt reuses a small amount of code from its private predecessor (design section 9, "Worth carrying over"). The predecessor is not published. Copying its code here publishes that code under this repository's license, the Mozilla Public License 2.0, which only its rights holder can allow (design section 9, the porting rule and the notes beside it, conditions D3, D7 and D11).

## Permission

- **2026-12-08, the owner, verbatim:** "yes you can copy code from the old project".
- **Rights:** on 2026-11-14 and 2026-11-15 the owner confirmed that DiMarco Technology Solutions Inc developed and owns that code and that the owner can relicense it. The design records those statements, paraphrased, beside section 9's porting rule; they were not otherwise checked. The predecessor's license file names a second company, which this record does not name; the owner confirmed, as that company's chief executive, that the code can be relicensed for it too (the same note in the design).
- **Reading** [judgement, by the main Claude session]: this repository has carried the MPL 2.0 since its first commit, so the permission to copy code here is read as permission to publish it under the MPL 2.0. The owner has not ruled on the license separately (design, the D11 note). If the owner rules otherwise, the copied files follow that ruling.

## How a file is copied

1. The bytes are taken from the predecessor's files as they stood at one commit. That commit's identifier is withheld at the owner's request, as elsewhere in this repository. The SHA-256 below is of the exact bytes copied, before any change, so anyone holding the predecessor can check it.
2. Before its commit, each copied file is scrubbed (condition D7): the predecessor's product and service names are replaced, no password may travel in an environment variable, every process start goes through `internal/platform/spawn`, and the file and its tests are searched for the predecessor's names, hosts and test data. References to the predecessor's private design and review documents are removed from comments.
3. Each copied file then starts with the license's Exhibit A notice and the line `Copyright 2026 DiMarco Technology Solutions Inc`, like every file here.
4. The table below gains one row per file, and the identifier of the commit that brought the file in is added in a following commit, so the record survives a rewrite of history.

## Files

None yet.
