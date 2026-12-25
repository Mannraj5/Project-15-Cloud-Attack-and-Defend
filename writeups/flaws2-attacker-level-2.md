# flaws2.cloud attacker level 2: secrets inside the container image

**Lesson for defenders:** a container image is not private just because the registry is. Anyone
who can pull it gets every file and every build command, including passwords baked in at build
time.

| | |
|---|---|
| Weakness | The level 1 role could pull the app's ECR image, which held the level 2 password |
| ATT&CK | T1552.001 Credentials in Files, T1525 Implant Internal Image, T1078.004 Valid Cloud Accounts |
| Date | 25 December 2026 |

## Root cause

The credentials leaked in [level 1](flaws2-attacker-level-1.md) belong to a role that can read
the `level2` ECR repository. The image for the level 2 website has its basic-auth password set
by a `RUN htpasswd` line in the Dockerfile, so the password is stored in the image's build
history and in a file inside it.

## Attack path

No Docker was needed. The image was pulled with the AWS CLI alone.

1. The level 1 role cannot browse ECR, but it can read the one repo:

   ```
   aws ecr list-images --repository-name level2        # tag: latest
   ```

2. Pulled the manifest, then the config blob and the small layers via presigned URLs:

   ```
   aws ecr batch-get-image --repository-name level2 --image-ids imageTag=latest
   aws ecr get-download-url-for-layer --repository-name level2 --layer-digest <digest>
   ```

3. The config blob's build history held the password:

   ```
   /bin/sh -c htpasswd -b -c /etc/nginx/.htpasswd flaws2 <password>
   ```

   and the small layers contained `/etc/nginx/.htpasswd`, the nginx config and
   `/var/www/html/index.htm`, which linked to level 3.

4. Logged in to the level 2 site with `flaws2` and that password. The page pointed to level 3.

The password is not kept in this repo.

## Fix

- **No secrets at build time.** Do not bake passwords into images with `RUN`, `ENV` or `ARG`;
  they stay in the layers and the build history. Inject secrets at run time from a secrets
  manager.
- **Lock down the registry.** Scope ECR pull to the principals that need it, and scan images
  for secrets (for example with Trivy) in the pipeline.
- **Rotate** the password, since it is in a pullable image.

## Detection

- `ecr:BatchGetImage` and `ecr:GetDownloadUrlForLayer` from an unexpected principal (here, a
  Lambda role) are CloudTrail management events worth alerting on.
- Image secret scanning in CI catches the password before the image ships.
- My [Project 9](https://github.com/Mannraj5/Project-9-Cloud-Detection-Engineering) rules do
  not cover ECR pulls yet; a rule on image pulls by non-CI principals is a candidate.
