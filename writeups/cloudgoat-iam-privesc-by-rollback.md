# CloudGoat: iam_privesc_by_rollback

**Lesson for defenders:** letting a user set an IAM policy's default version is an admin-level
power. Old versions of a policy are kept, and one of them may grant far more than the current
one.

| | |
|---|---|
| Weakness | A low-privilege user can roll a managed policy back to an old, admin-granting version |
| ATT&CK | T1098 Account Manipulation, T1548 Abuse Elevation Control Mechanism |
| Scenario | Rhino Security Labs CloudGoat `iam_privesc_by_rollback` |
| Account | `harbourline-sandbox` (dedicated, budget-alarmed), Sydney |
| Date | 25 December 2026 |

## Root cause

The user `raynor` starts with a policy whose current version allows only `iam:Get*`,
`iam:List*` and `iam:SetDefaultPolicyVersion`. A managed policy keeps up to five versions. One
older version of this same policy grants full admin (`Action: *`, `Resource: *`).
`SetDefaultPolicyVersion` lets raynor make that old version active, which escalates raynor to
admin without any `iam:PutUserPolicy` or `iam:AttachPolicy` call.

## Mapping first (method, not luck)

Before exploiting, the risky permission was identified with Cloudsplaining, which flags
`iam:SetDefaultPolicyVersion` as a privilege-escalation action on raynor's policy. Reading the
policy's versions then showed which one to restore.

## Attack path

As `raynor` (starting keys from the scenario):

1. Confirmed the limited starting permissions, e.g. `aws s3 ls` is denied.

2. Listed the policy and its versions:

   ```
   aws iam list-attached-user-policies --user-name raynor-<id>
   aws iam list-policy-versions --policy-arn <arn>      # v1 (default) .. v5
   ```

3. Read each version and found the admin one:

   ```
   aws iam get-policy-version --policy-arn <arn> --version-id v3
   # { "Action": "*", "Effect": "Allow", "Resource": "*" }
   ```

4. Rolled the default back to it:

   ```
   aws iam set-default-policy-version --policy-arn <arn> --version-id v3
   ```

5. Confirmed admin: raynor could now create an IAM user (`cg-pwned-proof`, removed
   afterwards), which the starting policy never allowed.

## Fix

- **Do not grant `iam:SetDefaultPolicyVersion`** to anyone who should not be an admin. It is
  equivalent to `iam:PutUserPolicy` on that policy.
- **Prune old policy versions.** Keep only the current one so there is nothing to roll back to.
  New versions should be created with `--set-as-default` and the old admin version deleted.
- **Scope it** with a permission boundary or an SCP that denies `iam:SetDefaultPolicyVersion`
  outside a break-glass role.

## Detection

- `SetDefaultPolicyVersion` is a CloudTrail management event and is rare in normal operations,
  so it alerts well on its own, especially when the actor is not a CI or admin role.
- Project 9 rule `aws_iam_policy_version_rollback` ([PR #2](https://github.com/Mannraj5/Project-9-Cloud-Detection-Engineering/pull/2)), live-validated: alert on
  `eventName = SetDefaultPolicyVersion` where the caller is outside an allow-list of
  deploy/admin principals. This fits the existing Project 9 IAM rule pattern
  (see `aws_iam_user_created_or_admin_attached`).
