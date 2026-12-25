# flaws.cloud level 6: over-permissive read-only key

**Lesson for defenders:** read-only is not harmless. A broad audit key lets an attacker map
the whole account, find a hidden API and call it. "No write access" does not mean "no risk".

| | |
|---|---|
| Weakness | A read-only key that could enumerate IAM, Lambda and API Gateway, plus an open API route |
| ATT&CK | T1526 Cloud Service Discovery, T1580 Cloud Infrastructure Discovery, T1078.004 Valid Cloud Accounts |
| Date | 25 December 2026 |

## Root cause

The level 6 user has `SecurityAudit` (read almost everything) and an extra policy
`list_apigateways` (`apigateway:GET`). Together these let an attacker read the account's
IAM policies, Lambda functions and API Gateway config, and the final API route has no
authentication, so anyone who finds it can call it.

## Attack path

The key is handed out on the level 6 page. It is read-only, so nothing here changes the
account.

1. Checked who the key is and what it can do:

   ```
   aws iam get-user                                   # user/Level6
   aws iam list-attached-user-policies --user-name Level6
   # MySecurityAudit, list_apigateways
   ```

2. Read the extra policy. It allows `apigateway:GET` on all REST APIs, a pointer to look there.

3. Listed Lambda functions and read the function's resource policy:

   ```
   aws lambda list-functions                          # function Level6 (python2.7)
   aws lambda get-policy --function-name Level6
   ```

   The policy allows API Gateway to invoke the function, and names the API in the condition:

   ```
   "AWS:SourceArn": "arn:aws:execute-api:us-west-2:<acct>:s33ppypa75/*/GET/level6"
   ```

4. Read the API's stage, then called it:

   ```
   aws apigateway get-stages --rest-api-id s33ppypa75   # Prod
   curl https://s33ppypa75.execute-api.us-west-2.amazonaws.com/Prod/level6
   "Go to http://theend-...flaws.cloud/..."
   ```

   The endpoint returned the final page. flAWS complete.

## Fix

- **Least privilege.** `SecurityAudit` is broad; most users do not need to read every policy,
  function and config in the account. Scope audit access to what the role actually reviews.
- **Authenticate the API.** The `GET /level6` route was open to the internet. Put an
  authoriser, API key or IAM auth on API Gateway routes that should not be public.
- **Do not rely on secret names.** The API id and Lambda name were meant to be hard to guess,
  but read access to IAM and Lambda handed them over.

## Detection

- Every call here is read-only and individually normal, so there is no single event to alert
  on. The signal is the pattern: one identity sweeping `iam:Get*`, `iam:List*`,
  `lambda:GetPolicy` and `apigateway:GET` in a short time is reconnaissance.
- GuardDuty's anomaly detection (`Discovery:*`, unusual API volume for a principal) is the
  practical catch. A CloudTrail rule counting distinct read APIs per identity in a window could
  approximate it. My [Project 9](https://github.com/Mannraj5/Project-9-Cloud-Detection-Engineering)
  rules do not cover enumeration yet; it is a candidate rule.
