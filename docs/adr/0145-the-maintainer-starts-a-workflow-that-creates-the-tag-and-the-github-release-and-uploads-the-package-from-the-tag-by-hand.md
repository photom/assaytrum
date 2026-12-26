# ADR 0145: The maintainer starts a workflow that creates the tag and the GitHub release, and uploads the package from the tag by hand

- Status: Superseded by ADR 0146
- Date: 2026-12-26
- Affects: `.github/workflows/release.yml`, the release guide, and the tags of the repository

## Context

A release has three parts: a tag on a commit of `main`, a release on GitHub with the notes of the version, and the package on crates.io. The maintainer tagged and uploaded 0.1.0 and 0.1.1 by hand.

Two things can go wrong that way. The package can come from a different commit than the maintainer meant: 0.1.0 came from a commit before the last two pull requests of its release, so the links of its README were broken on crates.io. And the tag can go to a commit that isn't the one of the package, because it names whatever commit is checked out.

An upload to crates.io is permanent. A tag and a GitHub release can be deleted.

## Options considered

For the tag and the GitHub release:

- (a) By hand, with a guide.
- (b) A workflow that starts when a tag arrives, and creates the GitHub release for it.
- (c) A workflow that the maintainer starts, and that creates both.

For the package:

- (d) The maintainer uploads it by hand.
- (e) The workflow uploads it too, with a short-lived token from the trusted publishing of crates.io.

For the order:

- (f) The upload first, then the tag.
- (g) The tag first, then the upload from the tag.

## Decision

Options (c), (d) and (g). The maintainer chose (c) and (d).

- The workflow Release starts only by hand, and takes the newest commit of `main`. The version is the one in `Cargo.toml`.
- It stops before it creates anything in these cases:
  - It was started on another branch.
  - A workflow that the push of this commit started has failed or still runs.
  - `CHANGELOG.md` has no section for the version, or its section "Unreleased" lists changes.
  - The tag exists.
- It then creates the tag, which is `v` and the version, and the GitHub release. The release holds the section of `CHANGELOG.md`, and below it the list of merged pull requests that GitHub makes.
- The maintainer checks out the tag and uploads the package from there.
- The token of the workflow can write the contents of the repository, which a tag and a release need. Besides the checkout, only the two steps that call GitHub get it. The workflow has no secret of its own.

With option (b), the maintainer still picks the commit by hand, and the workflow finds a mistake only after the tag is public. Option (e) would put the right to publish the crate into the repository, so everyone who can change a workflow on `main` could use it. With option (f), nothing checks the commit before the package goes out, and the upload is the one part that nobody can take back.

## Consequences

Positive:

- The tag, the notes and the package come from one commit, whose tests have passed.
- The notes of a release are those that the pull request of the version showed.
- A mistake in the version or the changelog stops the release while nothing is public.

Negative:

- The upload is still a step that the maintainer can forget. Until it is done, GitHub shows a version that crates.io doesn't have.
- The tag is a lightweight one without a signature. The commit that it names is signed.
- The workflow waits for nothing. If the maintainer starts it before the other workflows of the commit are done, it fails and has to be started again.

## References

- [ADR 0045](0045-the-assaytrum-package-is-licensed-mit-and-unicode-3-0-and-its-source-data-stays-outside-it.md), what the package holds
- [Release a version](../how-to/release-a-version.md)
