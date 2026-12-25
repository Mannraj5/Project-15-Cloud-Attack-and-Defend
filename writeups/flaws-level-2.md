# flaws.cloud level 2: bucket open to any AWS user

**Lesson for defenders:** "Any Authenticated AWS User" does not mean users in your own
account. It means anyone with any AWS account, and an account is free to create.

| | |
|---|---|
| Weakness | Any signed-in AWS user, from any account, can list the bucket |
| ATT&CK | T1619 Cloud Storage Object Discovery, T1530 Data from Cloud Storage |
| Date | 25 December 2026 |

## Root cause

S3 access control lists have a built-in group called `AuthenticatedUsers`. The name sounds
internal, but it covers every AWS account in the world. This bucket gives that group
permission to list its files.

## Attack path

1. Tried the level 1 method, with no credentials. It was blocked:

   ```
   aws s3 ls s3://<level 2 bucket>/ --no-sign-request --region us-west-2
   ```

   ```
   An error occurred (AccessDenied) when calling the ListObjectsV2 operation: Access Denied
   ```

2. Ran the same command signed in to an unrelated AWS account, using a read-only audit role:

   ```
   aws s3 ls s3://<level 2 bucket>/ --profile <own profile> --region us-west-2
   ```

   ```
   2017-02-27 13:02:15      80751 everyone.png
   2017-03-03 14:47:17       1433 hint1.html
   2017-02-27 13:04:39       1035 hint2.html
   2017-02-27 13:02:14       2786 index.html
   2017-02-27 13:02:14         26 robots.txt
   2017-02-27 13:02:15       1051 secret-e4443fc.html
   ```

3. Opened `secret-e4443fc.html` in a browser.

   ![The secret page](../evidence/F2-secret-page.png)

## Fix

- Give list access only to the specific roles or accounts that need it, in a bucket policy.
- Turn ACLs off (Object Ownership set to "Bucket owner enforced"), so this group cannot be used at all.
- Keep S3 Block Public Access on. It treats a grant to `AuthenticatedUsers` as public.

New buckets have had the last two on by default since April 2023, so this mostly affects
older buckets.

Not tested here: the bucket belongs to the author of flaws.cloud.

## Detection

- As in [level 1](flaws-level-1.md), listing is an S3 data event and is not in CloudTrail by default.
- With data events on, look for `ListObjects` calls where the caller's account is not one of your own.
- IAM Access Analyzer reports the open grant itself.
