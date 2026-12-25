# Results

Generated from `registers/challenges.yml` by `python -m lab results`. Do not edit by hand.

| # | Challenge | Status | Weakness | ATT&CK | Fix | Detection |
|---|---|---|---|---|---|---|
| F1 | [flaws.cloud level 1](../writeups/flaws-level-1.md) | done | Public bucket listing | T1619, T1530 | Keep s3:GetObject public, remove public s3:ListBucket | S3 data events (off by default); Access Analyzer for the setting |
| F2 | [flaws.cloud level 2](../writeups/flaws-level-2.md) | done | Bucket listing open to any AWS account | T1619, T1530 | Grant named roles only, turn ACLs off, keep Block Public Access on | S3 data events (off by default); Access Analyzer for the setting |
| F3 | [flaws.cloud level 3](../writeups/flaws-level-3.md) | done | AWS key committed to git, then uploaded to a public bucket | T1552.001, T1619, T1078.004 | Keep .git off the web, never commit secrets, rotate leaked keys, scan in CI | Behavioural - leaked key used from a new IP or making new calls (GuardDuty) |
| F4 | [flaws.cloud level 4](../writeups/flaws-level-4.md) | done | EBS snapshot shared publicly, with a password on the disk | T1580, T1552.001 | Keep snapshots private, keep secrets off the disk, rotate, block public snapshots | ModifySnapshotAttribute add-all (p9:aws_ebs_snapshot_or_ami_shared) |
| F5 | [flaws.cloud level 5](../writeups/flaws-level-5.md) | done | Open proxy allows SSRF to the EC2 metadata service | T1090, T1552.005, T1078.004 | Require IMDSv2, block link-local/private ranges in the proxy, scope the role | GuardDuty InstanceCredentialExfiltration (role creds used off-instance) |
| F6 | [flaws.cloud level 6](../writeups/flaws-level-6.md) | done | Over-permissive read-only key plus an unauthenticated API route | T1526, T1580, T1078.004 | Least-privilege audit access, authenticate API Gateway routes, don't rely on secret names | Behavioural - one identity enumerating many read APIs (GuardDuty Discovery) |
| A1 | [flaws2.cloud attacker level 1](../writeups/flaws2-attacker-level-1.md) | done | PIN validated only in JavaScript; Lambda leaks its env on bad input | T1190, T1552, T1078.004 | Validate server-side, return generic errors, least-privilege role | Lambda role creds used off-Lambda (GuardDuty); spike of API 500s |
| A2 | [flaws2.cloud attacker level 2](../writeups/flaws2-attacker-level-2.md) | done | App password baked into the ECR container image | T1552.001, T1525, T1078.004 | No build-time secrets, scope ECR pull, scan images, rotate | ECR pull by an unexpected principal (CloudTrail); image secret scanning in CI |
| A3 | flaws2.cloud attacker level 3 | pending | — | — | — | — |
| D1 | [flaws2.cloud defender path](../writeups/flaws2-defender.md) | done | Reconstructing the attack from CloudTrail; the tell is role creds used off-host | T1552, T1552.001, T1552.005, T1078.004 | Alert on a role's creds appearing from an IP other than where the role runs (GuardDuty/Athena) | GuardDuty InstanceCredentialExfiltration; Athena query grouping sourceIP per role |
| C1 | [CloudGoat iam_privesc_by_rollback](../writeups/cloudgoat-iam-privesc-by-rollback.md) | pending | SetDefaultPolicyVersion lets a user restore an old admin policy version | T1098, T1548 | Remove SetDefaultPolicyVersion, prune old policy versions, boundary/SCP | Alert on SetDefaultPolicyVersion by non-admin principals (planned P9 rule) |
| C2 | [CloudGoat iam_privesc_by_key_rotation](../writeups/cloudgoat-iam-privesc-by-key-rotation.md) | pending | Self-settable tag gates credential + MFA management over other users | T1098.001, T1556.006, T1548 | Scope self-service to own ARN, split tagging from cred management, user-enrolled MFA | TagUser then CreateAccessKey/EnableMFADevice on a different user (planned P9 rule) |
| C3 | [CloudGoat lambda_privesc](../writeups/cloudgoat-lambda-privesc.md) | pending | iam:PassRole + Lambda lets a user run code as an admin role | T1098, T1548, T1078.004 | Constrain PassRole to scoped roles, remove the service-assumable admin role, split duties | CreateFunction passing a privileged role then Invoke; admin-attach (existing P9 rule) |
| C4 | CloudGoat cloud_breach_s3 | pending | — | — | — | — |

**9 of 14 done.**
