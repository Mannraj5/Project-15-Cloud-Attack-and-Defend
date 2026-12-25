# flaws2.cloud attacker level 1: validation only in the browser

**Lesson for defenders:** input checks in JavaScript protect nobody. The server must validate
too, and it must never return its own environment in an error.

| | |
|---|---|
| Weakness | PIN checked only client-side; the Lambda dumps its environment on a malformed input |
| ATT&CK | T1190 Exploit Public-Facing Application, T1552 Unsecured Credentials, T1078.004 Valid Cloud Accounts |
| Date | 25 December 2026 |

## Root cause

The page asks for a 100-digit PIN, and the only check that the input is a number is in the
page's JavaScript. The form posts to an API Gateway + Lambda. When the Lambda receives a value
it cannot parse as a number, it throws, and its error handler returns the whole process
environment, including the Lambda role's temporary AWS credentials and the account id.

## Attack path

1. Read the hint: the validation is only in JavaScript.

2. Sent a non-numeric code straight to the API, skipping the page:

   ```
   curl -G --data-urlencode 'code=x' \
     https://<api>.execute-api.us-east-1.amazonaws.com/default/level1
   ```

3. The Lambda returned HTTP 500 `Error, malformed input` followed by a JSON dump of its
   environment:

   ```
   {"AWS_ACCESS_KEY_ID":"ASIA...","AWS_SECRET_ACCESS_KEY":"...","AWS_SESSION_TOKEN":"...",
    "AWS_LAMBDA_FUNCTION_NAME":"level1", ... account <flaws2 account> ... }
   ```

   (Values not kept in this repo.)

4. Confirmed the credentials are the function's own role, a valid identity inside the flaws2
   account:

   ```
   aws sts get-caller-identity
   # assumed-role/level1/level1
   ```

   A plain number (a wrong PIN) just gives a 301 back to the page with `?incorrect`. The whole
   leak depends on sending input the server did not expect.

These credentials are the entry to level 2.

## Fix

- **Validate on the server.** Never trust the client. Check and sanitise the input in the
  Lambda before using it.
- **Do not leak the environment.** Catch errors and return a generic message. A stack trace or
  an environment dump in an HTTP response hands an attacker the function's credentials.
- **Least privilege for the role**, so leaked credentials reach as little as possible.

## Detection

- The credentials are used away from Lambda almost immediately. GuardDuty
  `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration` (and its Lambda equivalent) flags
  a Lambda role's credentials used from an outside IP.
- A spike of 500s from one API Gateway route is worth an alarm; it is often someone probing the
  error handling.
