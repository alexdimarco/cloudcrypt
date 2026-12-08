# Working agreement for AI agents

This is a public repository. `CONTRIBUTING.md` binds you exactly as it binds a person: read it before you change anything. In addition:

- Read the design sections a change touches. `docs/design-alpha-architecture.md` is long: find the section with grep and read it with an offset rather than relying on a summary.
- Never weaken a test to get green. Do not delete, skip or loosen one, and do not edit a fixture, golden file or vector to match the code. Prove each fix red, then green, and keep each test's "Break it by" line true.
- Keep private names out of this repository: in code, tests and documents, name no person other than the repository owner (alexdimarco on GitHub), and write no email address, host name, network address or name of a private project.
- Do not run `go get`, `go mod tidy` or `go mod vendor` without the matching change to `docs/dependencies.md`. A module outside that list needs the owner's decision first.
- Correct the design and its review only with dated notes beside the original text.
- Mark estimates as [judgement] and unchecked facts as [recall]. Report the commands you ran and their real results; never say a test passed unless you saw it pass.
