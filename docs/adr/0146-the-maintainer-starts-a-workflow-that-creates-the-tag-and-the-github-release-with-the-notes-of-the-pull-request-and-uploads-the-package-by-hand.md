# ADR 0146: The maintainer starts a workflow that creates the tag and the GitHub release with the notes of the pull request, and uploads the package by hand

- Status: Accepted
- Date: 2026-12-26
- Affects: `.github/workflows/release.yml`, the release guide, the tags of the repository, and where the notes of a release stand

## Context

A release has four parts: a tag on a commit of `main`, a page on GitHub, the notes that say what changed for a user of the crate, and the package on crates.io.

Three things can go wrong when the maintainer makes each part by hand:

- The package can come from a different commit than the maintainer meant. 0.1.0 came from a commit before the last two pull requests of its release, so the links of its README were broken on crates.io.
- The tag can go to a commit that isn't the one of the package, because it names whatever commit is checked out.
- Notes that stand in a file of the repository and on the page of the release are two copies of one text, and someone has to keep them the same.

GitHub can make a list of the merged pull requests. Most of their titles say nothing to a user: 0.1.2 has 30 pull requests, and only eight changes that a user of the crate notices.

An upload to crates.io is permanent. A tag and a GitHub release can be deleted.

## Options considered

For the tag and the GitHub release:

- (a) By hand, with a guide.
- (b) A workflow that starts when a tag arrives, and creates the GitHub release for it.
- (c) A workflow that the maintainer starts, and that creates both.

For the notes:

- (d) A changelog file in the repository, whose section the workflow copies to the page.
- (e) The description of the pull request that the released commit comes from, which is normally the one that raises the version. The workflow copies its section "Release notes" to the page.
- (f) GitHub's list of merged pull requests alone.

For the package:

- (g) The maintainer uploads it by hand.
- (h) The workflow uploads it too, with a short-lived token from the trusted publishing of crates.io.

For the order:

- (i) The upload first, then the tag.
- (j) The tag first, then the upload from the tag.

## Decision

Options (c), (e), (g) and (j).

- The workflow Release starts only by hand, and takes the newest commit of `main`. The version is the one in `Cargo.toml`.
- It stops before it creates anything in these cases:
  - It was started on another branch.
  - A workflow that the push of this commit started has failed or still runs.
  - The pull request that the commit comes from has no section "Release notes" in its description. This also catches a pull request that was merged after the one that raised the version, whose changes would otherwise come out without notes.
  - The tag exists.
- It then creates the tag, which is `v` and the version, and the GitHub release. The page holds the notes, and below them GitHub's list of merged pull requests.
- The releases page on GitHub is the only place in which the notes of all versions stand. The repository has no changelog file.
- The maintainer checks out the tag and uploads the package from there.
- The token of the workflow can write the contents of the repository, which a tag and a release need. Besides the checkout, only the steps that call GitHub get it. The workflow has no secret of its own.

With option (b), the maintainer still picks the commit by hand, and the workflow finds a mistake only after the tag is public. Option (d) keeps the two copies. Option (f) hides what matters to a user among changes of the tests and the documents. Option (h) would put the right to publish the crate into the repository, so everyone who can change a workflow on `main` could use it. With option (i), nothing checks the commit before the package goes out, and the upload is the one part that nobody can take back.

## Consequences

Positive:

- The tag, the notes and the package come from one commit, whose tests have passed.
- The maintainer writes the notes once, and reviews them in the pull request.
- A mistake in the version or in the notes stops the release while nothing is public.

Negative:

- The upload is still a step that the maintainer can forget. Until it is done, GitHub shows a version that crates.io doesn't have.
- No file collects the changes as they are merged. Whoever prepares a release goes through the commits since the last tag.
- The notes aren't in the repository, so a copy of it without GitHub doesn't have them.
- The tag is a lightweight one without a signature. The commit that it names is signed.
- The workflow waits for nothing. If the maintainer starts it before the other workflows of the commit are done, it fails and has to be started again.

## References

- [ADR 0045](0045-the-assaytrum-package-is-licensed-mit-and-unicode-3-0-and-its-source-data-stays-outside-it.md), what the package holds
- [Release a version](../how-to/release-a-version.md)
