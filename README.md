# Home perimeter

Home perimeter summarizes supervised evidence about inventory, network access,
configuration drift and endpoint indicators. Observations describe their scope
and freshness. Run the manual collector on the host and keep its evidence and
private report there. The initial container serves health and readiness using
local synthetic evidence.

## Local checks

With Python 3.13:

```sh
python3 -m unittest discover -s tests -v
python3 -m home_perimeter replay
```

Keep private input and policy files outside the checkout. Use an owner-only
state directory, then run the manual report:

```sh
install -d -m 0700 "$HOME/.local/state/home-perimeter"
python3 -m home_perimeter analyze \
  --state-dir "$HOME/.local/state/home-perimeter" \
  --input /path/to/private-observations.json \
  --policy /path/to/private-policy.json
```

The private report carries coverage details. The fixed-label metric file is
the input to the separate, bounded host publisher when telemetry is approved.

## Release and promotion

Pull requests and pushes to `main` run synthetic checks, build an amd64 image,
and exercise its health endpoints in a constrained container on a GitHub-hosted
runner. Once `main` has the required protections and review, manually dispatch
**Scanner checks and image release** against `main` or push a new annotated
`perimeter-release-*` tag on the current `main` commit:

```sh
git fetch origin main
git tag -a perimeter-release-002 -m 'Publish perimeter release 002' FETCH_HEAD
git push origin refs/tags/perimeter-release-002
```

Tag releases verify the remote tag and protected `main` before the build and
again just before the registry push. The publish job builds and
tests its image on the same runner, then verifies the GHCR digest by pulling it
and comparing the image ID. It also retrieves the public manifest with an
anonymous pull token and verifies the manifest bytes against that digest. The
run summary records the source commit, immutable digest and retention tag.

The source repositories and GHCR package are public. The t640 workload uses the
immutable image reference without a registry credential. The publication job
uses its scoped GitHub Actions token for registry writes.

In the configuration repository, open a reviewed PR for the digest from the
successful run. Argo CD syncs the reviewed configuration revision manually.
Retain both release tags until the rollback exercise verifies a Ready pod
using the prior digest after a Git revert.
