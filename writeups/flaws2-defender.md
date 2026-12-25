# flaws.cloud2 defender path: reconstructing the attack from CloudTrail

**Lesson for defenders:** the whole attacker path leaves one clear signal in CloudTrail — a
role's credentials used from an IP that is not where that role runs. You do not need fancy
tooling to find it; `jq` over the logs is enough.

| | |
|---|---|
| What this is | Incident response over the CloudTrail logs of the attacker path |
| ATT&CK seen | T1552 Unsecured Credentials, T1552.001 Credentials in Files, T1552.005 Instance Metadata, T1078.004 Valid Cloud Accounts |
| Date | 25 December 2026 |

## The data

The defender track gives read access to a public S3 bucket, `flaws2-logs`, with the CloudTrail
logs of one successful attack: 37 events on 2018-11-28, 22:31–23:09 UTC. Downloaded and merged
with:

```
aws s3 sync s3://flaws2-logs . --no-sign-request
# gunzip + jq to sort the Records by eventTime
```

## What the logs show

Two IP addresses matter: the AWS service IP where the Lambda runs, and the attacker's own
external IP. The same roles appear from both.

| Time (UTC) | Identity | Source | Event | Note |
|---|---|---|---|---|
| 23:02–23:03 | AWS account | attacker IP | `GetObject` ×many | reading the public level 1 site |
| 23:03:12 | `level1` role | **Lambda IP** | `CreateLogStream` (denied) | the Lambda running normally |
| 23:03:13 | apigateway | service | `Invoke` | the attacker hitting the PIN API |
| **23:04:54** | `level1` role | **attacker IP** | `ListObjects` | **leaked Lambda creds, used off-Lambda** |
| 23:05:53 | `level1` role | attacker IP | `ListImages` | enumerating ECR |
| 23:06:17 | `level1` role | attacker IP | `BatchGetImage` | pulling the level 2 image |
| 23:06:33 | `level1` role | attacker IP | `GetDownloadUrlForLayer` | downloading the layers |
| **23:09:28** | `level3` task role | **attacker IP** | `ListBuckets` | **stolen ECS task-role creds** |

The story matches the attacker path exactly: the level 1 Lambda credentials leak and are reused
from the attacker's IP, they pull the level 2 image from ECR, and finally the level 3 container's
ECS task-role credentials are used from the same external IP to list the account's buckets.

## The detection

The single strongest signal is **a role's credentials used from a source IP that is not the
one the role runs from.** `level1` ran at the Lambda's IP, then appeared at the attacker's IP.
`level3` is an ECS task role that should only ever be seen from inside AWS, yet it called
`ListBuckets` from an external IP.

- **GuardDuty** turns this into findings automatically:
  `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration` (and the Lambda/ECS equivalents).
- **Athena** over this same bucket answers it with SQL: group `sourceIPAddress` per
  `userIdentity.sessionContext...arn` and flag any role seen from more than one network, or any
  `*:role/*` principal with an external `sourceIPAddress`.
- Supporting signals: a burst of API Gateway 500s (the PIN probe), and `ecr:BatchGetImage` from
  a Lambda role.

## What would have stopped or caught it

- Server-side input validation and no environment dump in errors (level 1).
- No secrets baked into images, and scoped ECR pull (level 2).
- IMDSv2 / no open proxy on the container (level 3).
- And, as a backstop, the detection above, so that even when a control fails the reuse of
  credentials off-host is caught.

This is the same idea as my [Project 9](https://github.com/Mannraj5/Project-9-Cloud-Detection-Engineering)
detection work: the attacks here (leaked role creds reused from outside) are a strong candidate
for a new Project 9 rule driven by GuardDuty's exfiltration findings.
