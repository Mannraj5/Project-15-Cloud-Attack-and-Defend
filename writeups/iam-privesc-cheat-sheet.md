# AWS IAM privilege-escalation cheat sheet

A reference for the IAM privilege-escalation paths seen in this project and the common ones
alongside them. It leads with the defence, because the point of the attacks is to know what to
stop and what to watch for.

Rows marked **(P15)** were exploited in this project; see the linked write-up.

## The three principles that stop most of this

1. **No wildcards on IAM and PassRole.** `iam:*` and `iam:PassRole` on `*` are admin in
   disguise. Scope every IAM action to the exact resource, and every `PassRole` to named roles
   with an `iam:PassedToService` condition.
2. **A user manages only its own credentials.** Self-service (keys, MFA, password) should be
   scoped to `${aws:username}`. The moment one user can touch another user's credentials, tags
   or policies, that is a path to impersonation.
3. **Least privilege on roles and trust.** A powerful role should be assumable by as few
   principals as possible, and should not exist at all if nothing needs it. Watch role trust
   policies as closely as identity policies.

## Methods

| Method | Key permission(s) | How it escalates | Fix | Detection |
|---|---|---|---|---|
| **Policy version rollback (P15)** | `iam:SetDefaultPolicyVersion` | Restore an older, more permissive version of a managed policy as the default | Don't grant it; prune old versions | Alert on `SetDefaultPolicyVersion` ([rule](https://github.com/Mannraj5/Project-9-Cloud-Detection-Engineering)) — see [write-up](cloudgoat-iam-privesc-by-rollback.md) |
| **Credential/MFA takeover via tag (P15)** | `iam:TagUser` + `iam:CreateAccessKey`/`iam:EnableMFADevice` gated on a tag | Tag a higher-priv user, then rotate their key or enrol MFA and act as them | Scope self-service to own ARN; split tagging from credential management | Alert on MFA registration and cross-user key creation — see [write-up](cloudgoat-iam-privesc-by-key-rotation.md) |
| **PassRole to Lambda (P15)** | `lambda:CreateFunction` + `lambda:InvokeFunction` + `iam:PassRole` | Create a function whose execution role is admin, run code as it | Constrain `PassRole`; remove the service-assumable admin role | Alert on `CreateFunction` + the admin action it performs — see [write-up](cloudgoat-lambda-privesc.md) |
| **PassRole to EC2 (instance profile) (P15)** | `ec2:RunInstances` + `iam:PassRole` + `iam:AddRoleToInstanceProfile` | Launch an instance with a powerful instance profile, use its role from the box | Constrain `PassRole`; limit who can run instances with profiles | Instance-role creds used off-instance (GuardDuty) — see [cloud_breach_s3](cloudgoat-cloud-breach-s3.md) |
| Attach or inline an admin policy | `iam:AttachUserPolicy` / `iam:PutUserPolicy` (or Group/Role) | Attach `AdministratorAccess` or an inline `*:*` to yourself | Never grant these on `*`; use permission boundaries | Alert on `AttachUserPolicy AdministratorAccess` (Project 9 rule 11) |
| New admin policy version | `iam:CreatePolicyVersion` with `--set-as-default` | Add a new version that grants `*:*` and make it default | Scope `iam:CreatePolicyVersion` to specific policies | Alert on `CreatePolicyVersion` on sensitive policies |
| Access key for another user | `iam:CreateAccessKey` on `*` | Mint a key for an admin user and use it | Scope to own ARN | Alert on `CreateAccessKey` where target ≠ caller (Project 9 rule 10 covers creation) |
| Console password for a user | `iam:CreateLoginProfile` / `iam:UpdateLoginProfile` | Set a console password on a privileged user | Scope to own ARN | Alert on `Create/UpdateLoginProfile` by a third party |
| Add self to a privileged group | `iam:AddUserToGroup` | Join a group that has admin | Scope group membership changes | Alert on `AddUserToGroup` for sensitive groups |
| Edit a role's trust policy | `iam:UpdateAssumeRolePolicy` + `sts:AssumeRole` | Make a powerful role trust you, then assume it | Lock down `UpdateAssumeRolePolicy` | Alert on trust-policy changes on privileged roles |
| PassRole to CloudFormation / Glue / Data Pipeline | `iam:PassRole` + that service's create/run | Hand a powerful role to a service that runs your input | Constrain `PassRole` per service | Alert on stack/job creation that passes a privileged role |

## How to find these before an attacker does

- **Cloudsplaining** scans an account's IAM and flags policies capable of privilege escalation,
  resource exposure and credential exposure. It named the `SetDefaultPolicyVersion` path in this
  project before it was exploited.
- **IAM Access Analyzer** reports external access and unused permissions.
- **Permission boundaries** cap what any principal in a team can reach, so a mistaken grant does
  not become account takeover.

The detections for the methods above live in the
[Project 9 detection repo](https://github.com/Mannraj5/Project-9-Cloud-Detection-Engineering);
the attack write-ups are in [this repo's writeups folder](.).
