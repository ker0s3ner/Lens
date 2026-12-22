# Release process

Lens publishes a macOS Apple Silicon app through the GitHub Actions workflow in `.github/workflows/release.yml`. Keep the app version, in-app notes, GitHub release body, and GitHub Pages archive in sync.

## Version numbers and names

Lens uses `x.y.z`:

- `x` is a major release. Give each major release a mathematical codename. Version 1 uses **Stokes**; version 2 uses **Cauchy**.
- `y` is a substantial feature release, normally monthly.
- `z` is a patch release for fixes and quality-of-life changes.

Keep the current major release's codename for its minor and patch versions.

## Release notes format

Add a new section at the top of `RELEASE_NOTES.md`:

```markdown
# Lens 1.0.1 — Stokes

A short summary of the release.

## New
- User-visible capability.

## Fixed
- User-visible bug fix.

## Removed
- Removed behavior, or "No user-facing capabilities were removed in this release."
```

Keep each item concrete. Include limitations for heuristic malware analysis and unsupported file or architecture cases. The app parses these headings from the release notes and shows them in a first-launch overlay. It stores the dismissed version in the user's `prefs.json`, then offers the notes again from **Help → What’s New**.

## Checklist

1. Update `version` in `Cargo.toml` and the Lens package entry in `Cargo.lock`. On a new major version, update `CODENAME` in `src/updater.rs`.
2. Add release notes with all three sections.
3. Add `docs/release-X.Y.Z.html`, then update `docs/releases.html` and `docs/whats-new.html`.
4. Update the README and roadmap's current-version status.
5. Commit and push the candidate. Wait for unit, smoke-corpus, golden-analysis, tag/version, and packaging checks in GitHub Actions.
6. After the candidate is ready, create and push the matching tag, such as `v1.0.1`. The tag workflow verifies the version, builds the app, and creates a GitHub release using the matching section from `RELEASE_NOTES.md`.
7. Confirm the GitHub release asset and release notes page are available.

Do not run the release workflow against a tag whose Cargo version or release-notes heading does not match. Do not report an artifact as published until the tag workflow completes successfully.
