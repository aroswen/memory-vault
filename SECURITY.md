# Security

This code has had no outside review yet. If you find a hole, we would much rather hear it from you.

## How to report

Use **Report a vulnerability** on the Security tab of this repository. Only the maintainers see it. If you can't, send a message to [@aroswen](https://x.com/aroswen) on X that says you found something, without the details, and we will answer from there.

Please give us a chance to fix it before you publish. We have no paid bounty.

## What matters most

- Opening a page, or part of one, without its key
- Adding to a vault without its signing key, or changing or removing a page
- Getting the recovery tool to show something the key's owner never wrote, without a warning
- Anything that leaks a backup code or a master key

## Already known

See "Known limits" in the [README](README.md). The sample vault's backup code is public on purpose, so adding pages to that vault is not a finding.

## We will never ask

Nobody from Aroswen will ask for your backup code, your master key or your wallet's seed phrase. Don't put them in a report.
