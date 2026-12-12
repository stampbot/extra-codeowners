# PR listing base filter: December 12, 2026

GitHub's `base` filter on the PR listing matched the two branch names we
tried exactly, and read `refs/heads/<name>` as `<name>`. A complete single
page carried no `Link` header, even when it was full. The
[branch-listing decision](../../explanation/adrs/2026-12-12-trust-branch-listings-in-one-response.md)
cites these observations.

We sent read-only `GET /repos/{owner}/{repo}/pulls` requests to github.com
from 16:24:23 to 16:24:48 UTC, against this project's public repository. The
requests were authenticated and went through `gh api` in GitHub CLI 2.89.0
with its default headers. The repository's default branch was at
`e41e6405de37bcc1b4a6cc89aa589e6b6f29035b`, and it held 324 PRs. 320 targeted
`main`, 8 of them open. The other four were closed, and each targeted a
different branch with a `/` in its name. No request changed anything, and no
deployed service took part.

The paged and open-only comparisons sent `sort=created&direction=asc`, as the
service does. The name variations sent only `base`, `state` and `per_page`.

## The names we tried matched exactly

`base=main` returned only PRs targeting `main`. A name made of lowercase
letters, `-` and one `/` returned only the PR targeting that branch. Paging `base=main&state=all` returned the
same 320 PR numbers as paging the unfiltered listing and keeping the entries
whose base was `main`. One request for `base=main&state=open` returned the
same 8 numbers as the open entries of that unfiltered listing, and every
entry's state was `open`.

A name that matched no branch returned `200` with an empty list, not an error.
So did each of these variations on `main`:

- A different case: `MAIN` and `Main`.
- A prefix of the name: `mai`.
- Path-like forms: `main/`, `/main`, `./main` and `main.`.
- Other ref forms: `heads/main`, `refs/main`, `refs/remotes/origin/main`,
  `origin/main`, `refs/pull/8/head` and `HEAD`.
- An owner-qualified form with the repository owner's login before a colon.
- The `refs/heads/` prefix in another case: `Refs/heads/main` and
  `REFS/HEADS/main`.

## The refs/heads/ prefix was removed

`base=refs/heads/main` returned PRs targeting `main`. The same held for a
branch name containing `/`. A branch whose own name starts with `refs/heads/`
would therefore be answered with another branch's PRs, or with an empty list
if that other branch has none.

## A complete page had no Link header

A one-entry listing requested with `per_page=1` filled its page and had no
`Link` header. Neither did the same listing with `per_page=100`, an empty
listing, or the 8 open PRs with `per_page=100`. The 8 open PRs requested with
`per_page=2` did carry one.

The probe saw no 100-entry page, so it doesn't show that a continuing page
always carries a `Link` header.

## Limits

This is one repository on github.com on one day. It doesn't cover GitHub
Enterprise Server. The two names it matched held only lowercase letters, `-`
and `/`. It says nothing about how the filter treats digits, `.`, `_`,
uppercase letters in a real branch name, or characters outside ASCII.

Nothing changed in the repository during the 25 seconds, so the run doesn't
show how a listing behaves while PRs are opened, closed or retargeted.

It also doesn't measure the service. How much shorter the repository fence is
after a push needs a run against a busy repository, which
[issue #415](https://github.com/stampbot/extra-codeowners/issues/415) tracks.
