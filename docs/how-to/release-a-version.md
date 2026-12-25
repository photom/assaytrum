# Release a version

Use this guide to publish a new version of the `assaytrum` crate on crates.io. The other crates of the workspace aren't published.

An upload is permanent. You can yank a version, which keeps new projects from using it, but you can't replace its contents or use its number again.

## Contents

- [Before you start](#before-you-start)
- [Choose the version](#choose-the-version)
- [Prepare the release](#prepare-the-release)
- [Upload the package](#upload-the-package)
- [Tag the release](#tag-the-release)
- [Check the release](#check-the-release)
- [Withdraw a release](#withdraw-a-release)
- [Related](#related)

## Before you start

You need the crates.io account that owns `assaytrum`, and an API token from [its settings](https://crates.io/settings/tokens). Give the token the scope `publish-update`, limit it to the crate `assaytrum`, and let it expire soon.

Anyone who has the token can publish in your name. Do the upload on a computer that only you use, and don't put the token in a file of the repository.

## Choose the version

Compare `main` with the last release. While the version is below 1.0.0, use this table ([STB-001](../reference/design/crates.md#public-interface)):

| Change since the last release | Next version after 0.1.0 |
|---|---|
| Code that uses the API outside `unstable-dkim2` has to change | 0.2.0 |
| Anything else, such as a bug fix, a new function or a change of the DKIM2 API | 0.1.1 |

## Prepare the release

Make these changes in one pull request:

1. Set `version` under `[workspace.package]` in `Cargo.toml`, and run `cargo check --workspace`, which updates `Cargo.lock`.
2. Give the section "Unreleased" at the top of `CHANGELOG.md` the version as its heading, and check that it names every change that a user of the crate notices.
3. Merge the pull request when CI passes. The Package job builds the package as crates.io would get it.

## Upload the package

Get the merged commit, and do everything except the upload:

```sh
git switch main
git pull
cargo publish -p assaytrum --all-features --dry-run
```

`cargo publish` stops if a file of the package has changes that aren't committed. If the dry run ends without an error and its output names the new version, upload the package. `cargo login` asks for the token, and `cargo logout` removes it from your computer:

```sh
cargo login
cargo publish -p assaytrum --all-features
cargo logout
```

## Tag the release

Tag the commit that you published, before you pull again:

```sh
git tag -a v0.1.0 -m "assaytrum 0.1.0"
git push origin v0.1.0
```

Then open [a new release on GitHub](https://github.com/photom/assaytrum/releases/new), choose the tag, and paste the section of `CHANGELOG.md`.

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
