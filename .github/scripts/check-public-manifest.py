"""Verify an exact release manifest with a credential-free GHCR token request."""

import argparse
import hashlib
import http.client
import json
import re
from urllib.parse import urlencode


REGISTRY = "ghcr.io"
PACKAGE = "mkoltsov/home-perimeter"
MANIFEST_TYPES = (
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)


def read_response(response, limit):
    body = response.read(limit + 1)
    if len(body) > limit:
        raise ValueError("response exceeded size limit")
    return body


def verify(digest):
    connection = http.client.HTTPSConnection(REGISTRY, timeout=10)
    try:
        query = urlencode({"service": REGISTRY, "scope": f"repository:{PACKAGE}:pull"})
        connection.request("GET", f"/token?{query}", headers={"Accept": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"anonymous token request returned HTTP {response.status}")
        payload = json.loads(read_response(response, 16384))
        token = payload.get("token") if isinstance(payload, dict) else None
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9._~+/=-]+", token):
            raise ValueError("anonymous token response was invalid")
        connection.request("GET", f"/v2/{PACKAGE}/manifests/{digest}", headers={
            "Accept": ", ".join(MANIFEST_TYPES),
            "Authorization": f"Bearer {token}",
        })
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"anonymous manifest request returned HTTP {response.status}")
        if response.getheader("Content-Type", "").split(";", 1)[0].strip() not in MANIFEST_TYPES:
            raise ValueError("anonymous response was not a container manifest")
        actual_digest = "sha256:" + hashlib.sha256(read_response(response, 65536)).hexdigest()
        if response.getheader("Docker-Content-Digest") != digest or actual_digest != digest:
            raise ValueError("anonymous manifest did not match the expected digest")
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("digest")
    digest = parser.parse_args().digest
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        parser.exit(1, "Public GHCR verification failed: expected a lowercase SHA-256 digest\n")
    try:
        verify(digest)
    except (OSError, http.client.HTTPException, UnicodeError, json.JSONDecodeError):
        parser.exit(1, "Public GHCR verification failed: invalid or unavailable registry response\n")
    except ValueError as error:
        parser.exit(1, f"Public GHCR verification failed: {error}\n")
    print(f"Verified public manifest for {REGISTRY}/{PACKAGE}@{digest}")


if __name__ == "__main__":
    main()
