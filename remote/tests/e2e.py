#!/usr/bin/env python3
"""End-to-end OAuth -> Streamable HTTP MCP -> two real S3-compatible stores.

Uses only the Python standard library. The OAuth client simulates ChatGPT's
protocol flow; this test does not log into the ChatGPT website or use secrets.
"""

import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import urlopen


HOST = "127.0.0.1"
PORT = 18080
PUBLIC_URL = "https://s3-mcp.example.test"
RESOURCE = f"{PUBLIC_URL}/mcp"
CLIENT_IDS = ("e2e-provider-a", "e2e-provider-b")
CALLBACKS = (
    "https://client-a.example.test/oauth/callback",
    "https://client-b.example.test/oauth/callback",
)
VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()

# Synthetic credentials for two disposable S3 containers; never production.
ACCOUNTS = (
    ("http://127.0.0.1:19000", "mcp-e2e-user-a", "mcp-e2e-password-a-123456"),
    ("http://127.0.0.1:19001", "mcp-e2e-user-b", "mcp-e2e-password-b-123456"),
)

PROTOCOL = "2025-11-25"
CALLED_TOOLS = set()
CALLED_ERRORS = {}


def assert_status(actual, expected, description):
    if actual != expected:
        raise AssertionError(f"{description}: expected HTTP {expected}, got {actual}")


def request(method, path, *, form=None, json_body=None, headers=None, timeout=30):
    """Return (HTTP status, lower-case headers, body); parse JSON or MCP SSE."""
    all_headers = {"Accept": "application/json"}
    all_headers.update(headers or {})
    data = None
    if form is not None:
        data = urlencode(form).encode()
        all_headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif json_body is not None:
        data = json.dumps(json_body, separators=(",", ":")).encode()
        all_headers["Content-Type"] = "application/json"

    conn = http.client.HTTPConnection(HOST, PORT, timeout=timeout)
    try:
        conn.request(method, path, body=data, headers=all_headers)
        response = conn.getresponse()
        status = response.status
        result_headers = {key.lower(): value for key, value in response.getheaders()}
        media = result_headers.get("content-type", "")
        if "text/event-stream" in media:
            # Streamable HTTP may keep the response open after emitting a result.
            # Stop at the first JSON-RPC response rather than waiting for EOF.
            payload = None
            for _ in range(512):
                line = response.readline()
                if not line:
                    break
                if line.startswith(b"data:"):
                    item = line[5:].strip()
                    if not item:
                        # MCP may send an empty SSE priming event first.
                        continue
                    event = json.loads(item)
                    if "id" in event:
                        payload = event
                        break
            if payload is None:
                raise AssertionError(f"no JSON-RPC response in SSE stream for {path}")
            body = payload
        else:
            raw = response.read()
            if "application/json" in media and raw:
                body = json.loads(raw)
            else:
                body = raw.decode("utf-8", errors="replace")
        return status, result_headers, body
    finally:
        conn.close()


def wait_for_s3_port(url, description, timeout=90):
    target = urlsplit(url)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((target.hostname, target.port), timeout=2):
                return
        except OSError:
            time.sleep(0.25)
    raise AssertionError(f"{description} did not open its S3 TCP port: {url}")


def wait_for_server(proc, timeout=45):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(f"remote MCP exited early (code {proc.returncode})")
        try:
            status, _, _ = request("GET", "/.well-known/oauth-authorization-server", timeout=2)
            if status == 200:
                return
        except (OSError, TimeoutError, http.client.HTTPException):
            pass
        time.sleep(0.2)
    raise AssertionError("remote MCP server did not become ready")


def open_login(*, client_id=CLIENT_IDS[0], redirect_uri=CALLBACKS[0], method="S256"):
    query = urlencode({
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "resource": RESOURCE,
        "state": "e2e-state",
        "scope": "mcp:access",
        "code_challenge_method": method,
        "code_challenge": CHALLENGE,
    })
    return request("GET", "/oauth/authorize?" + query)


def begin_login(client_index=0):
    status, headers, html = open_login(
        client_id=CLIENT_IDS[client_index], redirect_uri=CALLBACKS[client_index]
    )
    assert_status(status, 200, "OAuth authorization form")
    assert 'name="secret_key"' in html
    match = re.search(r'name="ticket" value="([^"]+)"', html)
    assert match, "login form must include one-time ticket"
    ticket = match.group(1)
    cookie = headers.get("set-cookie", "")
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert f"oauth_login={ticket}" in cookie
    return ticket


def submit_login(ticket, account, *, secret=None, send_cookie=True):
    endpoint, access_key, real_secret = account
    form = {
        "ticket": ticket,
        "endpoint": endpoint,
        "region": "us-east-1",
        "access_key": access_key,
        "secret_key": secret if secret is not None else real_secret,
        "test_bucket": "",
    }
    headers = {"Cookie": f"oauth_login={ticket}"} if send_cookie else {}
    # In GitHub Actions we connect to a loopback HTTP listener directly.
    # A real browser sends this Secure cookie through the public HTTPS proxy.
    return request("POST", "/oauth/authorize", form=form, headers=headers)


def exchange(code, client_index=0, verifier=VERIFIER):
    return request("POST", "/oauth/token", form={
        "grant_type": "authorization_code",
        "client_id": CLIENT_IDS[client_index],
        "code": code,
        "redirect_uri": CALLBACKS[client_index],
        "code_verifier": verifier,
    })


def refresh(token, client_index=0):
    return request("POST", "/oauth/token", form={
        "grant_type": "refresh_token", "client_id": CLIENT_IDS[client_index],
        "refresh_token": token,
    })


def connect_account(account, client_index=0):
    # The TCP listener can open before the S3 backend has loaded its IAM
    # credentials (especially SeaweedFS with fresh metadata storage).
    for attempt in range(90):
        ticket = begin_login(client_index)
        status, headers, _ = submit_login(ticket, account)
        if status == 303:
            break
        assert_status(status, 401, "S3 startup credential validation")
        time.sleep(0.5)
    else:
        raise AssertionError("S3 backend did not become ready for authenticated requests")
    redirect = headers.get("location", "")
    assert redirect.startswith(CALLBACKS[client_index] + "?"), f"unexpected OAuth redirect: {redirect}"
    query = parse_qs(urlsplit(redirect).query)
    assert query.get("state") == ["e2e-state"], "OAuth state not round-tripped"
    code = query["code"][0]

    status, _, error = exchange(code, client_index, verifier="wrong-verifier")
    assert_status(status, 400, "reject invalid PKCE verifier")
    assert error.get("error") == "invalid_grant"

    status, _, wrong_client = exchange(code, 1 - client_index)
    assert_status(status, 400, "reject code exchange from other OAuth client")
    assert wrong_client.get("error") == "invalid_grant"

    status, headers, tokens = exchange(code, client_index)
    assert_status(status, 200, "valid code + PKCE exchange")
    assert headers.get("cache-control") == "no-store"
    assert tokens["token_type"] == "Bearer"
    assert tokens["access_token"] and tokens["refresh_token"]

    status, _, again = exchange(code, client_index)
    assert_status(status, 400, "reject authorization code reuse")
    assert again.get("error") == "invalid_grant"
    return tokens


class Mcp:
    def __init__(self, access_token):
        self.token = access_token
        self.session = None
        self.protocol = PROTOCOL
        self.next_id = 1

    def rpc(self, method, params=None):
        rpc_id = self.next_id
        self.next_id += 1
        payload = {"jsonrpc": "2.0", "id": rpc_id, "method": method}
        if params is not None:
            payload["params"] = params
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": self.protocol,
        }
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        status, response_headers, response = request(
            "POST", "/mcp", json_body=payload, headers=headers
        )
        assert_status(status, 200, f"MCP {method}")
        assert isinstance(response, dict), f"MCP {method} gave no JSON-RPC body"
        assert response.get("id") == rpc_id, f"mismatched JSON-RPC ID for {method}"
        assert "error" not in response, f"JSON-RPC {method} failed: {response.get('error')}"
        if method == "initialize":
            self.session = response_headers.get("mcp-session-id")
            assert self.session, "MCP server did not issue a session ID"
            self.protocol = response["result"]["protocolVersion"]
        return response["result"]

    def initialize(self):
        self.rpc("initialize", {
            "protocolVersion": PROTOCOL,
            "capabilities": {},
            "clientInfo": {"name": "mcp-e2e-client", "version": "1.0"},
        })
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": self.protocol,
            "Mcp-Session-Id": self.session,
        }
        status, _, _ = request("POST", "/mcp", json_body={
            "jsonrpc": "2.0", "method": "notifications/initialized"
        }, headers=headers)
        assert_status(status, 202, "MCP initialized notification")
        return self

    def tool(self, name, arguments=None, *, expect_failure=False):
        CALLED_TOOLS.add(name)
        response = self.rpc("tools/call", {"name": name, "arguments": arguments or {}})
        output = "\n".join(
            part.get("text", "") for part in response.get("content", []) if part.get("type") == "text"
        )
        if expect_failure:
            assert response.get("isError") or "Failed" in output or "❌" in output, (
                f"MCP tool {name} unexpectedly succeeded: {output}"
            )
        else:
            assert not response.get("isError") and not output.lstrip().startswith("❌"), (
                f"MCP tool {name} reported an error: {response}"
            )
        return output


def verify_dcr_with_s3(account):
    registration = {
        "redirect_uris": [CALLBACKS[0]],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "scope": "mcp:access",
    }
    status, headers, metadata = request("POST", "/oauth/register", json_body=registration)
    assert_status(status, 201, "DCR public-client registration")
    assert headers["cache-control"] == "no-store"
    assert metadata["redirect_uris"] == [CALLBACKS[0]]
    assert metadata["token_endpoint_auth_method"] == "none"
    assert "client_secret" not in metadata
    dynamic_id = metadata["client_id"]
    assert dynamic_id.startswith("dcr1.")

    status, _, duplicated = request("POST", "/oauth/register", json_body=registration)
    assert_status(status, 201, "DCR repeat registration")
    assert duplicated["client_id"] == dynamic_id

    for bad_request in (
        {**registration, "redirect_uris": ["https://evil.example/callback"]},
        {**registration, "redirect_uris": ["http://127.0.0.1/callback"]},
        {**registration, "token_endpoint_auth_method": "client_secret_post"},
        {**registration, "grant_types": ["client_credentials"]},
    ):
        status, _, _ = request("POST", "/oauth/register", json_body=bad_request)
        assert_status(status, 400, "reject unsafe DCR registration")

    status, _, _ = open_login(client_id=dynamic_id + "tampered", redirect_uri=CALLBACKS[0])
    assert_status(status, 400, "reject tampered signed DCR client ID")
    status, _, _ = open_login(client_id=dynamic_id, redirect_uri=CALLBACKS[1])
    assert_status(status, 400, "reject DCR redirect URI substitution")

    status, headers, page = open_login(client_id=dynamic_id, redirect_uri=CALLBACKS[0])
    assert_status(status, 200, "DCR authorization with valid PKCE")
    ticket = re.search(r'name="ticket" value="([^"]+)"', page)
    assert ticket, page
    status, result_headers, _ = submit_login(ticket.group(1), account)
    assert_status(status, 303, "DCR S3 credential authorization")
    redirect = urlsplit(result_headers["location"])
    assert result_headers["location"].startswith(CALLBACKS[0] + "?"), result_headers
    code = parse_qs(redirect.query)["code"][0]
    status, _, tokens = request("POST", "/oauth/token", form={
        "grant_type": "authorization_code",
        "client_id": dynamic_id,
        "code": code,
        "redirect_uri": CALLBACKS[0],
        "code_verifier": VERIFIER,
    })
    assert_status(status, 200, "DCR OAuth code exchange")
    assert tokens["access_token"] and tokens["refresh_token"]
    return dynamic_id, tokens


def verify_discovery_and_unauthenticated():
    status, headers, err = request("POST", "/mcp", json_body={
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": PROTOCOL, "capabilities": {}, "clientInfo": {"name": "unauth", "version": "1"}},
    }, headers={"Accept": "application/json, text/event-stream"})
    assert_status(status, 401, "unauthenticated MCP")
    assert "resource_metadata=" in headers.get("www-authenticate", "")
    assert err["error"] == "invalid_token"

    status, _, resource = request("GET", "/.well-known/oauth-protected-resource")
    assert_status(status, 200, "protected resource metadata")
    assert resource["resource"] == RESOURCE
    assert PUBLIC_URL in resource["authorization_servers"]

    status, _, auth = request("GET", "/.well-known/oauth-authorization-server")
    assert_status(status, 200, "authorization server metadata")
    assert auth["issuer"] == PUBLIC_URL
    assert "S256" in auth["code_challenge_methods_supported"]
    assert "authorization_code" in auth["grant_types_supported"]
    assert auth["registration_endpoint"] == PUBLIC_URL + "/oauth/register"
    assert "none" in auth["token_endpoint_auth_methods_supported"]
    status, _, alias = request("GET", "/.well-known/oauth-authorization-server/mcp")
    assert_status(status, 200, "MCP path OAuth AS metadata")
    assert alias == auth

    status, _, error = open_login(redirect_uri="https://evil.example/callback")
    assert_status(status, 400, "reject unregistered OAuth redirect")
    assert error["error"] == "invalid_request"

    status, _, error = open_login(method="plain")
    assert_status(status, 400, "reject PKCE plain")
    assert error["error"] == "invalid_request"

    status, _, error = open_login(
        client_id=CLIENT_IDS[1], redirect_uri=CALLBACKS[0]
    )
    assert_status(status, 400, "reject redirect URI belonging to another client")
    assert error["error"] == "invalid_request"

    status, _, error = open_login(client_id="unregistered", redirect_uri=CALLBACKS[0])
    assert_status(status, 400, "reject unregistered MCP client")
    assert error["error"] == "invalid_request"

    ticket = begin_login()
    status, _, _ = submit_login(ticket, ACCOUNTS[0], send_cookie=False)
    assert_status(status, 400, "reject login without CSRF cookie")

    ticket = begin_login()
    status, _, body = submit_login(ticket, ACCOUNTS[0], secret="incorrect-s3-password")
    assert_status(status, 401, "reject invalid S3 credentials")
    assert "connection failed" in body.lower()


def verify_s3_operations(a, b, work_dir):
    client_a = Mcp(a["access_token"]).initialize()
    client_b = Mcp(b["access_token"]).initialize()

    tools = client_a.rpc("tools/list")["tools"]
    names = {tool["name"] for tool in tools}
    assert len(names) == 68, f"expected unchanged 68 upstream tools; got {len(names)}"
    required = {
        "create_bucket", "head_bucket", "list_buckets", "list_objects",
        "upload_content", "head_object", "get_object", "copy_object",
        "delete_object", "delete_objects", "presigned_url",
        "initiate_multipart_upload", "upload_part", "list_parts",
        "complete_multipart_upload", "abort_multipart_upload", "delete_bucket",
    }
    assert required.issubset(names), f"missing required S3 tools: {required - names}"

    bucket_a = "s3-mcp-e2e-account-a"
    bucket_b = "s3-mcp-e2e-account-b"
    assert "Successfully created bucket" in client_a.tool("create_bucket", {"bucket_name": bucket_a})
    assert "Successfully created bucket" in client_b.tool("create_bucket", {"bucket_name": bucket_b})

    listing_a = client_a.tool("list_buckets")
    listing_b = client_b.tool("list_buckets")
    assert bucket_a in listing_a and bucket_b not in listing_a, listing_a
    assert bucket_b in listing_b and bucket_a not in listing_b, listing_b
    assert "Bucket found" in client_a.tool("head_bucket", {"bucket_name": bucket_a})
    try:
        location = client_a.tool("get_bucket_location", {"bucket_name": bucket_a})
        assert bucket_a in location, location
    except AssertionError as error:
        # Continue all remaining Core calls even if a provider returns an
        # invalid LocationConstraint XML document; record a genuine FAIL.
        CALLED_ERRORS["get_bucket_location"] = str(error)[:400]

    # Even if the caller supplies the other account's bucket name, the
    # underlying S3 credentials must not allow cross-account access.
    client_b.tool("head_bucket", {"bucket_name": bucket_a}, expect_failure=True)
    client_a.tool("head_bucket", {"bucket_name": bucket_b}, expect_failure=True)

    payload = "oauth-mcp-e2e-object-persisted-after-restart"
    put = client_a.tool("upload_content", {
        "bucket_name": bucket_a, "object_key": "e2e.txt",
        "content": payload, "content_type": "text/plain",
    })
    assert "Content uploaded successfully" in put, put
    read = client_a.tool("get_object", {"bucket_name": bucket_a, "object_key": "e2e.txt"})
    assert payload in read, read
    assert "Object metadata retrieved" in client_a.tool(
        "head_object", {"bucket_name": bucket_a, "object_key": "e2e.txt"}
    )
    assert "e2e.txt" in client_a.tool("list_objects", {
        "bucket_name": bucket_a, "prefix": "e2e", "max_keys": 5
    })
    download_path = work_dir / "downloaded.txt"
    downloaded = client_a.tool("get_object", {
        "bucket_name": bucket_a, "object_key": "e2e.txt",
        "mode": "download", "local_path": str(download_path),
    })
    assert "Downloaded" in downloaded or "downloaded" in downloaded, downloaded
    assert download_path.read_text() == payload

    upload_path = work_dir / "upload-file.txt"
    upload_path.write_text("file-upload-via-MCP")
    uploaded_file = client_a.tool("upload_file", {
        "local_file_path": str(upload_path),
        "bucket_name": bucket_a, "object_key": "upload-file.txt",
        "content_type": "text/plain",
    })
    assert "File uploaded successfully" in uploaded_file, uploaded_file
    assert "file-upload-via-MCP" in client_a.tool("get_object", {
        "bucket_name": bucket_a, "object_key": "upload-file.txt"
    })
    copied = client_a.tool("copy_object", {
        "source_bucket": bucket_a, "source_key": "e2e.txt",
        "destination_bucket": bucket_a, "destination_key": "copied.txt",
    })
    assert "Object copied successfully" in copied, copied
    assert payload in client_a.tool(
        "get_object", {"bucket_name": bucket_a, "object_key": "copied.txt"}
    )

    # Multipart: test initiate -> local-file part upload -> parts -> complete.
    part_path = work_dir / "part.bin"
    part_path.write_bytes(b"x" * (5 * 1024 * 1024 + 1024))
    started = client_a.tool("initiate_multipart_upload", {
        "bucket_name": bucket_a, "object_key": "multipart.bin",
        "content_type": "application/octet-stream",
    })
    upload_id_match = re.search(r"\*\*Upload ID:\*\* `([^`]+)`", started)
    assert upload_id_match, f"could not parse multipart upload id: {started}"
    upload_id = upload_id_match.group(1)
    uploaded = client_a.tool("upload_part", {
        "local_file_path": str(part_path),
        "bucket_name": bucket_a,
        "object_key": "multipart.bin",
        "upload_id": upload_id,
        "part_number": 1,
    })
    etag_match = re.search(r"\*\*Part ETag:\*\* `([^`]+)`", uploaded)
    assert etag_match, f"could not parse multipart ETag: {uploaded}"
    assert "Part 1" in client_a.tool("list_parts", {
        "bucket_name": bucket_a, "object_key": "multipart.bin", "upload_id": upload_id,
    })
    completed = client_a.tool("complete_multipart_upload", {
        "bucket_name": bucket_a, "object_key": "multipart.bin",
        "upload_id": upload_id,
        "parts": [{"part_number": 1, "etag": etag_match.group(1)}],
    })
    assert "Multipart upload completed" in completed, completed
    assert "Object metadata retrieved" in client_a.tool(
        "head_object", {"bucket_name": bucket_a, "object_key": "multipart.bin"}
    )

    # An interrupted multipart upload must be abortable.
    started = client_a.tool("initiate_multipart_upload", {
        "bucket_name": bucket_a, "object_key": "aborted.bin",
    })
    abort_id = re.search(r"\*\*Upload ID:\*\* `([^`]+)`", started)
    assert abort_id, started
    assert "Multipart upload aborted" in client_a.tool("abort_multipart_upload", {
        "bucket_name": bucket_a, "object_key": "aborted.bin",
        "upload_id": abort_id.group(1),
    })

    # Presign and actually download over S3 HTTP, not just validate URL format.
    signed = client_a.tool("presigned_url", {
        "bucket_name": bucket_a, "object_key": "e2e.txt", "expires_in_secs": 60,
    })
    assert "Presigned URL generated" in signed, signed
    url_match = re.search(r"```\n(https?://[^\s]+)\n```", signed)
    assert url_match, f"presigned link missing: {signed}"
    with urlopen(url_match.group(1), timeout=10) as response:
        assert response.read().decode() == payload

    assert bucket_a in client_a.tool("list_buckets")
    return client_a, client_b, bucket_a, bucket_b, payload


def run_e2e(binary, backend, group="core"):
    for idx, (endpoint, _, _) in enumerate(ACCOUNTS):
        wait_for_s3_port(endpoint, f"S3 account {idx + 1}")

    with tempfile.TemporaryDirectory(prefix="rustfs-mcp-e2e-") as work:
        root = Path(work)
        config = root / "remote.toml"
        state_path = root / "oauth-state.enc"
        key = root / "state.key"
        key.write_bytes(os.urandom(32))
        key.chmod(0o600)
        config.write_text(
            f'listen = "{HOST}:{PORT}"\n'
            f'public_url = "{PUBLIC_URL}"\n'
            f'state_path = "{state_path}"\n'
            f'encryption_key_path = "{key}"\n'
            'allowed_s3_endpoints = ["http://127.0.0.1:19000", "http://127.0.0.1:19001"]\n'
            '\n[[oauth_clients]]\n'
            f'client_id = "{CLIENT_IDS[0]}"\n'
            f'redirect_uris = ["{CALLBACKS[0]}"]\n'
            '\n[[oauth_clients]]\n'
            f'client_id = "{CLIENT_IDS[1]}"\n'
            f'redirect_uris = ["{CALLBACKS[1]}"]\n'
        )

        log_path = root / "server.log"
        proc = None
        log = log_path.open("a", encoding="utf-8")

        def start():
            nonlocal proc
            proc = subprocess.Popen(
                [str(binary), str(config)],
                stdout=log, stderr=subprocess.STDOUT,
            )
            wait_for_server(proc)

        def stop():
            nonlocal proc
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            proc = None

        try:
            print(f"[E2E:{backend}] start OAuth MCP and two independent S3 servers", flush=True)
            start()
            from tool_matrix import GROUPS, run_group, verify_core_coverage, verify_inventory
            assert group in GROUPS, f"unknown matrix group: {group}"
            if group != "core":
                print(f"[E2E:{backend}/{group}] run per-tool S3 operations", flush=True)
                token = connect_account(ACCOUNTS[0], 0)
                client = Mcp(token["access_token"]).initialize()
                run_group(client, group, backend, root)
                print(f"PASS: all {len(GROUPS[group])} tool calls attempted in {group}", flush=True)
                return
            print("[E2E] discovery, unauthenticated requests and negative OAuth tests", flush=True)
            verify_discovery_and_unauthenticated()
            print("[E2E] dynamic registration, S3 authorization and OAuth token exchange", flush=True)
            dcr_id, dcr_tokens = verify_dcr_with_s3(ACCOUNTS[0])
            print("[E2E] connect two distinct S3 accounts using OAuth + PKCE", flush=True)
            a = connect_account(ACCOUNTS[0], 0)
            b = connect_account(ACCOUNTS[1], 1)
            print("[E2E] initialize MCP, check 68 tools and read/write S3", flush=True)
            old_a, _, bucket_a, bucket_b, payload = verify_s3_operations(a, b, root)
            verify_inventory(old_a)

            assert state_path.exists(), "encrypted state was not written"
            data = state_path.read_bytes()
            for forbidden in (ACCOUNTS[0][1], ACCOUNTS[0][2], a["access_token"], b["refresh_token"]):
                assert forbidden.encode() not in data, "encrypted state contains plaintext secrets"

            print("[E2E] restart MCP and reuse existing OAuth connections", flush=True)
            stop()
            start()
            restored_a = Mcp(a["access_token"]).initialize()
            restored_b = Mcp(b["access_token"]).initialize()
            restored_dcr = Mcp(dcr_tokens["access_token"]).initialize()
            assert bucket_a in restored_dcr.tool("list_buckets")
            status, _, _ = open_login(client_id=dcr_id, redirect_uri=CALLBACKS[0])
            assert_status(status, 200, "DCR registration survives restart")
            assert payload in restored_a.tool(
                "get_object", {"bucket_name": bucket_a, "object_key": "e2e.txt"}
            )
            assert bucket_b in restored_b.tool("list_buckets")
            assert bucket_b not in restored_a.tool("list_buckets")
            # The old transport session is intentionally not durable.
            assert old_a.session != restored_a.session

            print("[E2E] S3 deletion and bucket cleanup after restart", flush=True)
            removed = restored_a.tool("delete_object", {
                "bucket_name": bucket_a, "object_key": "copied.txt",
            })
            assert "Object deleted successfully" in removed, removed
            batch = restored_a.tool("delete_objects", {
                "bucket_name": bucket_a,
                "object_keys": ["multipart.bin", "upload-file.txt"],
            })
            assert "Batch delete completed" in batch and "**Failed:** 0" in batch, batch
            removed = restored_a.tool("delete_object", {
                "bucket_name": bucket_a, "object_key": "e2e.txt",
            })
            assert "Object deleted successfully" in removed, removed
            assert "No objects found" in restored_a.tool("list_objects", {
                "bucket_name": bucket_a,
            })
            assert "Successfully deleted bucket" in restored_a.tool("delete_bucket", {
                "bucket_name": bucket_a,
            })
            assert "Successfully deleted bucket" in restored_b.tool("delete_bucket", {
                "bucket_name": bucket_b,
            })

            print("[E2E] refresh and revoke tokens after restart", flush=True)
            status, _, rotated = refresh(a["refresh_token"], 0)
            assert_status(status, 200, "refresh after restart")
            refreshed_a = Mcp(rotated["access_token"]).initialize()
            assert len(refreshed_a.rpc("tools/list")["tools"]) == 68
            assert bucket_b not in refreshed_a.tool("list_buckets")

            status, _, response = refresh(a["refresh_token"], 0)
            assert_status(status, 400, "detect refresh replay")
            assert response.get("error") == "invalid_grant"

            status, _, response = request("POST", "/mcp", json_body={
                "jsonrpc": "2.0", "id": 1, "method": "tools/list"
            }, headers={"Authorization": "Bearer " + rotated["access_token"],
                        "Accept": "application/json, text/event-stream"})
            assert_status(status, 401, "replay invalidated token family")

            status, _, _ = request("POST", "/oauth/revoke", form={
                "client_id": CLIENT_IDS[1], "token": b["access_token"]
            })
            assert_status(status, 200, "revoke account B")
            status, _, _ = request("POST", "/mcp", json_body={
                "jsonrpc": "2.0", "id": 1, "method": "tools/list"
            }, headers={"Authorization": "Bearer " + b["access_token"],
                        "Accept": "application/json, text/event-stream"})
            assert_status(status, 401, "revoked account B denied")

            print("[E2E] restart again and confirm revoked tokens stay invalid", flush=True)
            stop()
            start()
            status, _, _ = request("POST", "/mcp", json_body={
                "jsonrpc": "2.0", "id": 1, "method": "tools/list"
            }, headers={"Authorization": "Bearer " + b["access_token"],
                        "Accept": "application/json, text/event-stream"})
            assert_status(status, 401, "revocation survived restart")
            verify_core_coverage(CALLED_TOOLS, backend, CALLED_ERRORS)
            print("PASS: OAuth + MCP + two S3 stores + restart + refresh/revoke", flush=True)
        except Exception:
            log.flush()
            try:
                print("\n--- Remote server output (last 80 lines) ---", flush=True)
                print("\n".join(log_path.read_text(errors="replace").splitlines()[-80:]), flush=True)
            except OSError:
                pass
            raise
        finally:
            stop()
            log.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--backend", choices=("silo", "seaweedfs"), required=True)
    parser.add_argument("--group", choices=(
        "core", "policy_acl", "bucket_config", "bucket_extras",
        "object_extras", "version_lock", "replication", "multipart_extra",
    ), default="core")
    args = parser.parse_args()
    run_e2e(args.binary.resolve(), args.backend, args.group)
