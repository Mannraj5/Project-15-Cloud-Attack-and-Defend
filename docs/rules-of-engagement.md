# Rules of engagement

If anything happens that is not on this page: stop, roll back and write it down.

## Scope

| Target | Allowed | Not allowed |
|---|---|---|
| flaws.cloud, flaws2.cloud | the levels, as the author's pages invite | denial of service, changing or deleting anything, other sites in the same accounts |
| CloudGoat | the `harbourline-sandbox` account only, in Sydney (`ap-southeast-2`) plus global IAM | the management, Dev and Prod accounts, any account I do not own, any university or employer system |

## Before each CloudGoat session

1. The sandbox budget alert is on.
2. `aws sts get-caller-identity` shows the sandbox account, not Dev.
3. The web scenario only accepts traffic from my own IP address.
4. The risky permissions are mapped before anything is exploited.

## Stop if

- a resource appears in any account other than the sandbox
- the project has cost more than US$5
- an alert or login shows up that is not part of the test
- `cloudgoat destroy` fails twice

## After each session

1. Remove anything created by hand, then run `cloudgoat destroy`.
2. Check IAM users and roles, access keys, EC2, Lambda, S3 and Secrets Manager for leftovers.
3. Set `destroyed` and `cost_usd` in `registers/challenges.yml`.

## Data

Keys found during a level are never committed, even the ones the author published on
purpose. Raw output stays in gitignored folders and screenshots are redacted.
