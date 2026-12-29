# Cloud Attack and Defend (AWS)

**Video walkthrough (7 min):** [youtu.be/ZwBID7m74RU](https://youtu.be/ZwBID7m74RU)

[![Video walkthrough: Cloud Attack and Defend](https://img.youtube.com/vi/ZwBID7m74RU/hqdefault.jpg)](https://youtu.be/ZwBID7m74RU)

**Status:** 13 of 14 challenges done, each with an attack path, a fix and a detection. The
14th (flAWS2 level 3) has a retired target and cannot be completed.

**Problem:** most cloud breaches start with a misconfiguration, not a new exploit. This
project takes known AWS misconfigurations, exploits each one in a legal lab, then works
out the fix and the detection.

## What is covered

| Track | Where it runs | Output |
|---|---|---|
| [flaws.cloud](http://flaws.cloud), 6 levels | the author's public lab | write-up per level |
| [flaws2.cloud](http://flaws2.cloud), attacker and defender paths | the author's public lab | write-up per level |
| [CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat), 4 scenarios | a separate sandbox account of my own | write-up, preventive fix, tested detection rule |

Progress: [docs/results.md](docs/results.md), generated from
[`registers/challenges.yml`](registers/challenges.yml).

## How each CloudGoat scenario runs

1. Deploy it in the sandbox account.
2. Map the risky permissions with [Cloudsplaining](https://github.com/salesforce/cloudsplaining) and trace role-to-role paths by hand.
3. Exploit it and map the steps to MITRE ATT&CK.
4. Write the fix and check that the same attack now fails.
5. Add a detection rule with tests to the [detection engineering repo](https://github.com/Mannraj5/Project-9-Cloud-Detection-Engineering).
6. Destroy it, check for leftovers and record the cost.

The limits are in the [rules of engagement](docs/rules-of-engagement.md).

An [IAM privilege-escalation cheat sheet](writeups/iam-privesc-cheat-sheet.md) pulls the IAM paths together with their fixes and detections.

**Cost:** the CloudGoat work ran in a dedicated sandbox account under a US$10 budget alarm. Total spend was **US$0.02** — a few cents of compute, VPC and storage, all torn down the same day. flAWS and flAWS2 are free.

## Checks

```
pip install -r requirements-dev.txt
python -m lab lint      # account IDs, emails, IPs, access keys
python -m lab results   # check the register, rebuild the results table
python -m lab done      # what is still open
python -m pytest -q
```
