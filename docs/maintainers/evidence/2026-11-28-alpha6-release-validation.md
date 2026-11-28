# November 28, 2026: Test the published alpha.6 image

The [published 1.0.0-alpha.6 release](https://github.com/stampbot/extra-codeowners/releases/tag/v1.0.0-alpha.6)
passed direct PR and serial merge-queue tests on GitHub.com. The image came
from commit `1f5222b153ed42a9fd6fd0843d57959b4a0bfdd0` and used digest
`sha256:588e5620aa606da0034b10f6c626a633fb2301ecc99526f0fb3e92ec980ddb2c`.

## What we ran

From 19:57 to 20:06 UTC, two isolated workers ran the published image with
separate SQLite databases. We replayed matching GitHub deliveries into their
webhook endpoints. Both workers read real policy and reviews and published
checks as the installed App. The disposable branches required one ordinary
review and the App as the expected check source, with no bypass.

## What GitHub did

- Without a queue, GitHub merged the eligible Stampbot-approved change and
  refused the out-of-scope change despite its Stampbot approval.
- In the serial queue, each eligible PR entered with a passing check on its
  test merge. The target stayed put until the App checked a separate candidate.
  Squash, merge commits, and rebase all advanced the target to the candidate
  the App had checked. The out-of-scope control never entered the queue.
- The rebase candidate contained two commits after the target. The App used
  its ancestry check before evaluating the candidate's changed paths.

The release attestation matched the 42 published asset digests. Image and
chart signatures, image provenance, and the OpenVEX attestation verified.
The final review covered changes since alpha.2, including the candidate
checks and their publication guards. The focused suite passed 346 tests
locally, with 51 skipped. The full release CI also passed.

We removed the temporary workers, branch rules, and refs. The test did not
change production branch rules or the App's webhook URL. It doesn't remove
the [direct-merge timing windows](../../explanation/threat-model.md#required-checks-without-a-merge-queue)
or cover queues that build grouped candidates.
