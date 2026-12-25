# flaws.cloud level 4: public EBS snapshot

**Lesson for defenders:** a snapshot is a full copy of a disk. If it is shared publicly,
anyone can mount it and read everything on it, including the secrets that were on that server.

| | |
|---|---|
| Weakness | An EBS snapshot of the web server was shared with everyone |
| ATT&CK | T1580 Cloud Infrastructure Discovery, T1552.001 Credentials in Files |
| Date | 25 December 2026 |

## Root cause

The level 4 web page sits behind HTTP basic auth. The owner once took a snapshot of the
server's disk and left its create-volume permission open to all AWS accounts. The snapshot
still holds the nginx setup, which sets the password in clear text.

## Attack path

Everything ran in my own dev account, in Sydney, with admin granted only for this task and
removed afterwards. The lab's own guardrail SCP limits that account to Sydney, so I copied
the snapshot into region first.

1. Using the leaked `backup` key from [level 3](flaws-level-3.md), found the snapshot:

   ```
   aws ec2 describe-snapshots --owner-ids <flaws account> --profile flaws3 --region us-west-2
   # snap-0b49342abd1bdcb89, 8 GiB
   ```

2. Copied it into my own account in Sydney, made a disk from it, attached it to a throwaway
   `t3.micro`, mounted it read-only and read the server's files. The instance was set to
   self-terminate and the disk to delete on termination.

3. Found the password in the nginx setup script and the owner's shell history:

   ```
   /home/ubuntu/setupNginx.sh
     htpasswd -b /etc/nginx/.htpasswd flaws <password>
   /etc/nginx/.htpasswd
     flaws:$apr1$...           # the hash, same secret
   ```

   The disk also leaked `/home/ubuntu/.bash_history`, `/root/.bash_history` and two `.viminfo`
   files, which showed the whole build and even the next level's address.

4. Logged in to `http://4d0cf09b…flaws.cloud` as `flaws` with that password.

5. Tore it all down: terminated the instance, deleted the copied snapshot, checked for
   leftover instances, volumes and snapshots (none), and removed the temporary admin grant.

The password is not in this repo. It is a public flaws.cloud answer, but the project keeps all
recovered secrets out of git.

## Fix

- Do not share snapshots publicly. Check `create-volume` permission on every snapshot and set
  it back to private. AWS Config and Access Analyzer both report public snapshots.
- Keep secrets off the disk. A password baked into a setup script ends up in every snapshot,
  backup and AMI of that server. Use a secrets manager, and pass secrets at deploy time.
- Rotate the password, since it is now in an image that was world-readable.
- An organisation can block public sharing outright with the EBS "block public access for
  snapshots" account setting.

## Detection

- `ModifySnapshotAttribute` that adds `all` to a snapshot's create-volume permission is a
  CloudTrail management event. My [Project 9](https://github.com/Mannraj5/Project-9-Cloud-Detection-Engineering)
  rule `aws_ebs_snapshot_or_ami_shared` (written in Project 12) alerts on exactly this.
- The reading happens in the attacker's own account, so the victim never sees it. The only
  signal on the victim side is the public-sharing event and the posture finding.
