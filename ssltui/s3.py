"""A small S3 client: the few calls ssltui needs, signed with AWS Signature V4.

Works with any S3-compatible service that supports conditional PUTs, such as
Cloudflare R2, MinIO, RustFS and AWS S3. Buckets are addressed by path.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import UTC, datetime

from ssltui import __version__


class S3Error(Exception):
    """A request failed. ``status`` is None if no usable answer came back.

    ``code`` is the service's name for the error, empty if it gave none.
    """

    def __init__(self, message: str, status: int | None = None, code: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class S3NotFoundError(S3Error):
    pass


class S3ConditionError(S3Error):
    """A conditional PUT was refused because the object had changed."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return None  # a signature is only valid for the host it was made for


_opener = urllib.request.build_opener(_NoRedirect)


@dataclass(frozen=True)
class S3Client:
    endpoint: str
    bucket: str
    region: str
    access_key_id: str
    secret_access_key: str = field(repr=False)
    timeout: float = 20.0
    attempts: int = 3

    def get(self, key: str) -> tuple[bytes, str]:
        """Return an object's content and ETag."""
        body, headers = self._request("GET", key)
        return body, headers.get("ETag", "")

    def put(
        self,
        key: str,
        data: bytes,
        if_match: str | None = None,
        if_absent: bool = False,
    ) -> None:
        """Store an object, optionally only if it is unchanged or absent.

        A retry can meet its own earlier success and raise S3ConditionError, so
        after one the caller must look at what is stored.
        """
        headers = {"Content-Type": "application/octet-stream"}
        if if_match is not None:
            headers["If-Match"] = if_match
        if if_absent:
            headers["If-None-Match"] = "*"
        self._request("PUT", key, data=data, headers=headers)

    def delete(self, key: str) -> None:
        self._request("DELETE", key)

    def list(self, prefix: str) -> list[str]:
        keys: list[str] = []
        query = {"list-type": "2", "prefix": prefix}
        while True:
            body, _ = self._request("GET", "", query=query)
            try:
                tree = ET.fromstring(body)
            except ET.ParseError as exc:
                raise S3Error(f"unreadable listing: {exc}") from exc
            keys += [e.text or "" for e in tree.iterfind("{*}Contents/{*}Key")]
            token = tree.findtext("{*}NextContinuationToken")
            if not token:
                return keys
            query = {**query, "continuation-token": token}

    def _request(
        self,
        method: str,
        key: str,
        query: dict[str, str] | None = None,
        data: bytes = b"",
        headers: dict[str, str] | None = None,
    ) -> tuple[bytes, http.client.HTTPMessage]:
        for attempt in range(1, self.attempts + 1):
            try:
                return self._send(method, key, query or {}, data, headers or {})
            except S3Error as exc:
                temporary = exc.status is None or exc.status == 429 or exc.status >= 500
                if not temporary or attempt == self.attempts:
                    raise
                time.sleep(0.5 * attempt)
        raise AssertionError("unreachable")

    def _send(
        self,
        method: str,
        key: str,
        query: dict[str, str],
        data: bytes,
        headers: dict[str, str],
    ) -> tuple[bytes, http.client.HTTPMessage]:
        url, signed = self._sign(method, key, query, data, headers)
        request = urllib.request.Request(
            url, data=data if method == "PUT" else None, headers=signed, method=method
        )
        try:
            with _opener.open(request, timeout=self.timeout) as response:
                return response.read(), response.headers
        except urllib.error.HTTPError as exc:
            with exc:
                raise _error_from(exc) from exc
        except (OSError, http.client.HTTPException) as exc:
            reason = getattr(exc, "reason", None) or exc
            raise S3Error(f"cannot reach {self.endpoint}: {reason}") from exc

    def _sign(
        self,
        method: str,
        key: str,
        query: dict[str, str],
        data: bytes,
        headers: dict[str, str],
    ) -> tuple[str, dict[str, str]]:
        now = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        base = urllib.parse.urlsplit(self.endpoint)
        path = base.path.rstrip("/") + "/" + self.bucket
        if key:
            path += "/" + key
        path = urllib.parse.quote(path, safe="/-_.~")
        query_string = "&".join(
            f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
            for k, v in sorted(query.items())
        )
        payload_hash = hashlib.sha256(data).hexdigest()
        to_sign = {
            **{k.lower(): v for k, v in headers.items()},
            "host": base.netloc,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": now,
        }
        names = ";".join(sorted(to_sign))
        canonical = "\n".join(
            [
                method,
                path,
                query_string,
                *(f"{k}:{to_sign[k].strip()}" for k in sorted(to_sign)),
                "",
                names,
                payload_hash,
            ]
        )
        scope = f"{now[:8]}/{self.region}/s3/aws4_request"
        text = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                now,
                scope,
                hashlib.sha256(canonical.encode()).hexdigest(),
            ]
        )
        signing_key = f"AWS4{self.secret_access_key}".encode()
        for part in scope.split("/"):
            signing_key = hmac.digest(signing_key, part.encode(), "sha256")
        signature = hmac.digest(signing_key, text.encode(), "sha256").hex()
        to_sign["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key_id}/{scope}, "
            f"SignedHeaders={names}, Signature={signature}"
        )
        to_sign["user-agent"] = f"ssltui/{__version__}"
        url = f"{base.scheme}://{base.netloc}{path}"
        return url + (f"?{query_string}" if query_string else ""), to_sign


def _error_from(exc: urllib.error.HTTPError) -> S3Error:
    code = message = ""
    try:
        tree = ET.fromstring(exc.read())
        code = tree.findtext("{*}Code") or ""
        message = tree.findtext("{*}Message") or ""
    except (ET.ParseError, OSError, http.client.HTTPException):
        pass
    text = f"{code or 'HTTP error'} ({exc.code})" + (f": {message}" if message else "")
    if exc.code == 404 and code != "NoSuchBucket":
        return S3NotFoundError(text, exc.code, code)
    # 409 is what S3 answers when two conditional writes collide.
    if exc.code in (409, 412):
        return S3ConditionError(text, exc.code, code)
    return S3Error(text, exc.code, code)
