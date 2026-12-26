# Release a version

Use this guide to release a new version of the `assaytrum` crate, first on GitHub and then on crates.io. The other crates of the workspace aren't published.

An upload to crates.io is permanent. You can yank a version, which keeps new projects from using it, but you can't replace its contents or use its number again.

## Contents

- [Before you start](#before-you-start)
- [Choose the version](#choose-the-version)
- [Prepare the release](#prepare-the-release)
- [Create the GitHub release](#create-the-github-release)
- [Upload the package](#upload-the-package)
- [Check the release](#check-the-release)
- [Withdraw a release](#withdraw-a-release)
- [Related](#related)

## Before you start

You need write access to the repository, the crates.io account that owns `assaytrum` and an API token from [its settings](https://crates.io/settings/tokens). Give the token the scope `publish-update`, limit it to the crate `assaytrum`, and let it expire soon.

Anyone who has the token can publish in your name. Do the upload on a computer that only you use, and don't put the token in a file of the repository.

## Choose the version

Compare `main` with the last release. While the version is below 1.0.0, use this table ([STB-001](../reference/design/crates.md#public-interface)):

| Change since the last release | Next version after 0.1.0 |
|---|---|
| Code that uses the API outside `unstable-dkim2` has to change | 0.2.0 |
| Anything else, such as a bug fix, a new function or a change of the DKIM2 API | 0.1.1 |

## Prepare the release

1. Go through the commits that change the crate since the last release, and note every change that a user of the crate notices:

   ```sh
   git log v0.1.0..main -- crates/assaytrum
   ```

2. Set `version` under `[workspace.package]` in `Cargo.toml`, and run `cargo check --workspace`, which updates `Cargo.lock`.
3. Open a pull request with this change. List your notes in its description, under the heading `## Release notes`.
4. Merge the pull request when CI passes. The Package job builds the package as crates.io would get it.
5. Wait until all workflows of the merged commit have passed, and merge nothing else until the GitHub release is there. Fuzz takes the longest, about eight minutes.

## Create the GitHub release

1. Open the [Release workflow](https://github.com/photom/assaytrum/actions/workflows/release.yml) and choose "Run workflow". Leave the branch at `main`, and start it.
2. When it ends, open the [releases](https://github.com/photom/assaytrum/releases) and read the new one.

The workflow tags the newest commit of `main` with `v` and the version. The release holds the notes from the pull request, and below them GitHub's list of merged pull requests.

If something isn't ready, the workflow stops before it creates anything, and its log names the cause ([REP-006](../reference/design/crates.md#crates-of-the-workspace)):

| Cause | What to do |
|---|---|
| Another workflow of the commit failed or still runs | Start it again when all of them have passed |
| The pull request of the newest commit has no section "Release notes" | Add the section to the description of that pull request, and start the workflow again. If it was merged after the one with the version, copy the notes from there, and add what it changed itself |
| The tag exists | Raise the version, as in [Prepare the release](#prepare-the-release) |
| It was started on another branch | Start it on `main` |

## Upload the package

Check out the tag, and do everything except the upload:

```sh
git fetch --tags
git switch --detach v0.1.1
cargo publish -p assaytrum --all-features --dry-run
```

`cargo publish` stops if a file of the package has changes that aren't committed. If the dry run ends without an error and its output names the new version, upload the package. `cargo login` asks for the token, and `cargo logout` removes it from your computer:

```sh
cargo login
cargo publish -p assaytrum --all-features
cargo logout
git switch main
```

If the dry run fails, crates.io doesn't have the version yet. Delete the release and its tag on GitHub, correct the fault in a pull request, and create the release again.

## Check the release

1. Open the [page of the crate](https://crates.io/crates/assaytrum), and follow a few links in its README.
2. Open the [API reference on docs.rs](https://docs.rs/assaytrum). docs.rs builds it after the upload, so it can take a while to appear.
3. Follow the tutorial [Sign a message and check it](../tutorials/sign-and-check-a-message.md) in a new project. It takes the crate from crates.io.

## Withdraw a release

If a version turns out to be broken, yank it, and publish a fixed one with the next number:

```sh
cargo yank assaytrum --version 0.1.0
```

A project that has the version in its `Cargo.lock` can still build with it. For a security fix, publish the fixed version first. Then yank the old one, and publish the security advisory on GitHub.

## Related

- [Publishing on crates.io](https://doc.rust-lang.org/cargo/reference/publishing.html) in the Cargo book
- [REP-005](../reference/design/crates.md#crates-of-the-workspace): what the package holds
