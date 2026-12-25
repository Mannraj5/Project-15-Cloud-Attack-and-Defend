# flaws.cloud level 3: leaked AWS key in git history

**Lesson for defenders:** deleting a secret in a later commit does not remove it. The old
version stays in the git history, and uploading a `.git` folder to a public bucket hands
that history to anyone.

| | |
|---|---|
| Weakness | A `.git` folder on a public website, with an AWS key in an old commit |
| ATT&CK | T1552.001 Credentials in Files, T1619 Cloud Storage Object Discovery, T1078.004 Valid Cloud Accounts |
| Date | 25 December 2026 |

## Root cause

The site was built in a git repository and the whole folder, `.git` included, was uploaded
to the website bucket. An AWS access key was committed, then removed in a second commit with
the message "Oops, accidentally added something I shouldn't have". The key still lives in the
first commit.

## Attack path

1. Listed the bucket (public, as in level 1) and saw a `.git/` folder next to the web files.

2. Downloaded the whole bucket into a local, gitignored folder:

   ```
   aws s3 sync s3://<level 3 bucket>/ ./flaws-level3 --no-sign-request --region us-west-2
   ```

3. Read the history. Two commits, and the second removes a file:

   ```
   git log --oneline --stat
   b64c8dc Oops, accidentally added something I shouldn't have   access_keys.txt | 2 --
   f52ec03 first commit                                          access_keys.txt | 2 ++
   ```

4. Recovered the deleted file from the first commit:

   ```
   git show f52ec03:access_keys.txt
   ```

   It held an access key ID and a secret access key for an IAM user named `backup`. (The key
   is not reproduced here; it is a long-disabled flaws.cloud example.)

5. Loaded the key into a throwaway profile and used it. The secret was read straight from the
   git history into the profile, so it was never copied by hand:

   ```
   aws sts get-caller-identity --profile flaws3     # user/backup
   aws s3 ls --profile flaws3
   ```

   The `backup` user can list every bucket in the account, which reveals the level 4 bucket
   (`level4-...flaws.cloud`) and the rest.

## Fix

- Never commit secrets. Use IAM roles or a secrets manager, not keys in files.
- Keep `.git`, `.env` and backups out of anything served to the web. Deploy built files only,
  from a clean folder.
- A secret that was ever committed is burned: rotate or delete the key, do not just remove the
  file. The flaws.cloud `backup` key has been disabled.
- Catch it before it ships: a pre-commit secret scanner (gitleaks) and a server-side push
  check. This repo runs gitleaks over its whole history in CI.
- Give the `backup` user only the permissions it needs. Listing every bucket is far more than a
  backup job requires.

## Detection

- Using the key is a normal, signed API call, so it looks legitimate on its own. The signals
  are behavioural: a key used from a new IP or country, calls the identity never made before
  (here, listing every bucket), or use of a key that belongs to a service user like `backup`.
- GuardDuty has findings for this: credentials used from a new network, and anomalous API
  calls. My [Project 9](https://github.com/Mannraj5/Project-9-Cloud-Detection-Engineering)
  rule for new access keys catches the key being *created*; catching the *use* of a leaked key
  needs that baseline of normal behaviour.
