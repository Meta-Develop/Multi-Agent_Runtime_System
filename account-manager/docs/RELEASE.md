# MARS Workbench release process

## Versioning

Semantic versioning. Until v1.0, minor versions may break compatibility, and the
changelog says so explicitly when they do.

Three files carry the version and must agree:

- `package.json`
- `src-tauri/Cargo.toml`
- `src-tauri/tauri.conf.json`

CI fails its version check if they disagree.

## Current CI previews

The `macos-dmg-preview` job in `.github/workflows/account-manager.yml` builds
unsigned preview `.dmg` files for `aarch64-apple-darwin` and
`x86_64-apple-darwin` on `macos-latest`. It runs on the workflow's pull requests,
pushes to `main` and tags, and manual dispatches. The existing push ignore for
`maco-coordination.json` still applies. Each workflow artifact is named
`mars-workbench-macos-<arch>-<commit>` and contains the disk image,
`SHA256SUMS.txt`, and a commit/status receipt, with 7-day retention. CI requires
exactly one image per target, runs `hdiutil verify` and `file`, and checks the
relative SHA-256 manifest with `shasum -a 256 -c SHA256SUMS.txt`.

These previews are unsigned and not notarized. The job uses no Apple or Tauri
signing secrets. Its failure does not change the required account-manager gate.
Adding the job does not establish a successful CI build or real-Mac acceptance;
installation, Keychain behavior, and account-authority verification remain open.

## Planned release steps

The release workflow and draft-release automation below are not yet implemented.
Preview workflow artifacts do not satisfy these release gates.

1. Confirm `main` is green on all three platforms.
2. Move `CHANGELOG.md`'s `Unreleased` section under the new version heading with
   today's date. Every user-visible change is listed; "various fixes" is not a
   changelog entry.
3. Bump the version in the three files above in one commit (for example,
   `Bump MARS Workbench version to 0.2.0`).
4. After implementing and validating a release workflow, tag `v0.2.0` and push
   the tag. That workflow must build every platform, attach checksummed
   artifacts, and open a draft release. Current tag CI only provides checks
   and previews.
5. Review the draft: verify the artifact list is complete and the checksums are
   attached.
6. Publish.

## Planned release artifacts and open gates

| Platform  | Planned release artifacts and remaining gates                                                         |
| --------- | ----------------------------------------------------------------------------------------------------- |
| Windows   | Signed NSIS `.exe` installer; open (portable executable preview is separate)                          |
| macOS     | Signed and notarized `.dmg` for `aarch64` and `x86_64`; open (CI job produces unsigned previews only) |
| Linux     | `.deb`, `.rpm`, AppImage; open                                                                        |
| Container | Multi-architecture image running the relay headlessly; open                                           |

Every release artifact must ship with a SHA-256 checksum. Release automation,
signing, notarization, and real-Mac Keychain/account-authority verification
remain open gates. Future signing keys belong in repository secrets and never
in the tree.

## Security releases

A fix for a credential-exposure issue ships as a patch release on its own, ahead
of any queued feature work, with the advisory published at the same time. See
[`../SECURITY.md`](../SECURITY.md).

## Pre-1.0 caveat

Until v1.0, releases are for evaluation. The README states the current status,
and it is updated in the same commit as the version bump.
