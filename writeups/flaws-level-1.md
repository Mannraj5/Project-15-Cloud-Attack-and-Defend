# flaws.cloud level 1: public bucket listing

**Lesson for defenders:** a public website bucket needs public read, not public list. A file
with a hard-to-guess name is not protected if anyone can list the bucket.

| | |
|---|---|
| Weakness | Everyone on the internet can list the bucket |
| ATT&CK | T1619 Cloud Storage Object Discovery, T1530 Data from Cloud Storage |
| Date | 25 December 2026 |

## Root cause

S3 has separate permissions for reading a file (`s3:GetObject`) and listing file names
(`s3:ListBucket`). The website only needs the first. The author says on the level 2 page that
the list permission for "Everyone" was added on purpose to create the flaw.

## Attack path

1. Looked up the domain, then one of its addresses:

   ```
   nslookup flaws.cloud
   nslookup <one of the addresses>
   ```

   The name came back as `s3-website-us-west-2.amazonaws.com`, so the site is an S3 static
   website in Oregon. The domain points straight at S3, so the bucket has the same name as
   the domain: `flaws.cloud`.

2. Listed the bucket with no credentials:

   ```
   aws s3 ls s3://flaws.cloud/ --no-sign-request --region us-west-2
   ```

   ```
   2017-03-14 14:00:38       2575 hint1.html
   2017-03-03 15:05:17       1707 hint2.html
   2017-03-03 15:05:11       1101 hint3.html
   2024-02-22 13:32:41       2861 index.html
   2018-07-11 02:47:16      15979 logo.png
   2017-02-27 12:59:28         46 robots.txt
   2017-02-27 12:59:30       1051 secret-dd02c7c.html
   ```

3. Opened `secret-dd02c7c.html` in a browser.

   ![The secret page](../evidence/F1-secret-page.png)

## Fix

Keep `s3:GetObject` public and remove public `s3:ListBucket`. The pages still load, but
nobody outside can see the file names.

For a new site, a stronger setup is a private bucket behind CloudFront with origin access
control, so S3 Block Public Access can stay on. Files that must stay secret do not belong in
a website bucket at all.

Not tested here: the bucket belongs to the author of flaws.cloud.

## Detection

- Listing a bucket is an S3 data event (`ListObjects`). CloudTrail does not record data
  events by default, so a normal trail would not show this attack. It needs S3 data events
  or S3 server access logs.
- It is easier to catch the setting than the attack: IAM Access Analyzer reports buckets that
  are open to the public. The change itself (`PutBucketAcl`, `PutBucketPolicy`) is a
  management event, which a normal trail does record.
