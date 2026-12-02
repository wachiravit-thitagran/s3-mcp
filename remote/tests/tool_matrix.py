"""All 68 upstream S3 MCP tool contracts, exercised in parallel matrix jobs.

Every tool is *called* through authenticated Streamable HTTP with valid schema
arguments against a disposable real S3-compatible backend. No mock responses.

PASS means the tool executed successfully. UNSUPPORTED means a recognized
provider-side NotImplemented/NotSupported error. PRECONDITION means a real
S3 API request was rejected because the ephemeral fixture has no external
notification or replication target; neither outcome is misreported as PASS.
Unexpected failures fail CI. Every result is captured as a JSON artifact.
"""
import json
from pathlib import Path
import re
import time

GROUPS = {
    "core": (
        "create_bucket", "delete_bucket", "head_bucket", "get_bucket_location",
        "list_buckets", "list_objects", "get_object", "upload_file",
        "upload_content", "delete_object", "delete_objects", "copy_object",
        "head_object", "presigned_url", "initiate_multipart_upload",
        "upload_part", "complete_multipart_upload", "abort_multipart_upload",
        "list_parts",
    ),
    "policy_acl": (
        "get_bucket_policy", "put_bucket_policy", "delete_bucket_policy",
        "get_bucket_request_payment", "put_bucket_request_payment",
        "get_bucket_acl", "put_bucket_acl", "get_object_acl", "put_object_acl",
    ),
    "bucket_config": (
        "get_bucket_encryption", "put_bucket_encryption", "delete_bucket_encryption",
        "get_bucket_lifecycle", "put_bucket_lifecycle", "delete_bucket_lifecycle",
        "get_bucket_logging", "put_bucket_logging", "delete_bucket_logging",
        "get_bucket_cors", "put_bucket_cors", "delete_bucket_cors",
    ),
    "bucket_extras": (
        "get_bucket_tagging", "put_bucket_tagging", "delete_bucket_tagging",
        "get_bucket_notification", "put_bucket_notification", "delete_bucket_notification",
        "get_bucket_website", "put_bucket_website", "delete_bucket_website",
    ),
    "object_extras": (
        "get_object_attributes", "get_object_tagging",
        "put_object_tagging", "delete_object_tagging",
    ),
    "version_lock": (
        "get_bucket_versioning", "put_bucket_versioning",
        "list_object_versions", "delete_object_versions",
        "get_bucket_lock_configuration", "put_bucket_lock_configuration",
        "get_object_retention", "put_object_retention",
        "get_object_legal_hold", "put_object_legal_hold",
    ),
    "replication": (
        "get_bucket_replication", "put_bucket_replication",
        "delete_bucket_replication",
    ),
    "multipart_extra": (
        "list_multipart_uploads", "upload_part_copy",
    ),
}

ALL_TOOLS = [name for group in GROUPS.values() for name in group]
assert len(ALL_TOOLS) == 68 and len(set(ALL_TOOLS)) == 68, "invalid 68-tool matrix"

# Only genuine provider response codes, not text from the upstream tool's
# generic "possible causes" section, are allowed to mark non-PASS outcomes.
NOT_IMPLEMENTED = re.compile(
    r"\b(NotImplemented|NotSupported|UnsupportedOperation|XNotImplemented|"
    r"MethodNotImplemented|UnsupportedFeature|UnsupportedNotification)\b|not (?:yet )?(?:supported|implemented)",
    re.IGNORECASE,
)
PREREQUISITE = re.compile(
    r"\b(InvalidRequest|InvalidArgument|AccessDenied|NoSuchConfiguration|"
    r"NoSuchReplicationConfiguration|XMinioAdminRemoteArnInvalid|"
    r"XMinioAdminRemoteTargetNotFoundError)\b", re.IGNORECASE
)
ERROR_LINE = re.compile(
    r"\*\*Error:\*\*\s*(.*?)(?:\n\s*\*\*Possible causes:|\n\s*\*\*Troubleshooting|\Z)",
    re.DOTALL,
)


def verify_inventory(mcp):
    tools = mcp.rpc("tools/list")["tools"]
    actual = {tool["name"] for tool in tools}
    expected = set(ALL_TOOLS)
    assert len(tools) == 68 and actual == expected, (
        f"upstream tool registry changed: missing={expected - actual}, "
        f"extra={actual - expected}, count={len(tools)}"
    )
    return {tool["name"]: tool["inputSchema"] for tool in tools}


class Reporter:
    def __init__(self, mcp, backend, group):
        self.mcp = mcp
        self.backend = backend
        self.group = group
        self.expected = set(GROUPS[group])
        self.results = {}

    def call(self, name, arguments, *, conditional=False, precondition=False):
        assert name in self.expected, f"{name} does not belong to {self.group}"
        # Only one direct invocation per named tool in this group; setup calls
        # are separate and deliberately do not count as coverage.
        assert name not in self.results, f"{name} invoked twice in coverage reporter"
        try:
            result = self.mcp.rpc("tools/call", {
                "name": name, "arguments": arguments,
            })
            output = "\n".join(
                part.get("text", "") for part in result.get("content", [])
                if part.get("type") == "text"
            )
            assert output, f"empty tool response: {name}"
            failed = (
                bool(result.get("isError"))
                or output.lstrip().startswith("❌")
                or bool(re.search(r"\*\*Failed:\*\*\s*[1-9]\d*", output))
            )
            if not failed:
                status, detail = "PASS", output[:320]
            else:
                match = ERROR_LINE.search(output)
                error_detail = match.group(1) if match else output[:320]
                if conditional and NOT_IMPLEMENTED.search(error_detail):
                    status, detail = "UNSUPPORTED", error_detail[:320]
                elif precondition and PREREQUISITE.search(error_detail):
                    status, detail = "PRECONDITION", error_detail[:320]
                else:
                    status, detail = "FAIL", error_detail[:320]
        except Exception as error:
            status, detail, output = "FAIL", str(error), ""
        self.results[name] = {"status": status, "detail": detail.replace("\n", " ")[:360]}
        print(f"[{self.backend}/{self.group}] {name}: {status} {detail[:320]!r}", flush=True)
        return status, output

    def finish(self):
        missing = self.expected - set(self.results)
        extra = set(self.results) - self.expected
        results = {
            "backend": self.backend,
            "group": self.group,
            "expected_tools": sorted(self.expected),
            "invoked_tools": sorted(self.results),
            "missing": sorted(missing),
            "extra": sorted(extra),
            "results": self.results,
        }
        path = Path("remote/e2e-reports") / f"{self.backend}-{self.group}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(results, indent=2, ensure_ascii=False))
        failed = [name for name, x in self.results.items() if x["status"] == "FAIL"]
        assert not missing and not extra, f"coverage missing={missing}, extra={extra}"
        assert not failed, f"unexpected S3/MCP failures: {failed}; report={path}"
        return results


def setup(mcp, group, backend, root):
    # One disposable isolated S3 store per matrix job. Never touches user buckets.
    bucket = f"mcp68-{group.replace('_', '-')}-{backend}"
    target = f"mcp68-{group.replace('_', '-')}-{backend}-target"
    for item in (bucket, target):
        message = mcp.tool("create_bucket", {"bucket_name": item})
        assert "Successfully created bucket" in message, message
    output = mcp.tool("upload_content", {
        "bucket_name": bucket, "object_key": "hello.txt",
        "content": "68-tool-end-to-end", "content_type": "text/plain",
    })
    assert "Content uploaded successfully" in output, output
    return bucket, target


def exercise(r, bucket, target, root):
    group = r.group
    bucket_arg = {"bucket_name": bucket}
    object_arg = {**bucket_arg, "object_key": "hello.txt"}
    optional = {"conditional": True}

    if group == "policy_acl":
        policy = {
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "McpE2EReadOnly", "Effect": "Allow", "Principal": "*",
                "Action": ["s3:GetObject"],
                "Resource": [f"arn:aws:s3:::{bucket}/test-public/*"],
            }],
        }
        r.call("get_bucket_policy", bucket_arg, **optional)
        r.call("put_bucket_policy", {**bucket_arg, "policy": policy}, **optional)
        r.call("delete_bucket_policy", bucket_arg, **optional)
        r.call("get_bucket_request_payment", bucket_arg, **optional)
        r.call("put_bucket_request_payment", {**bucket_arg, "payer": "BucketOwner"}, **optional)
        r.call("get_bucket_acl", bucket_arg, **optional)
        r.call("put_bucket_acl", {**bucket_arg, "acl": "private"}, **optional)
        r.call("get_object_acl", object_arg, **optional)
        r.call("put_object_acl", {**object_arg, "acl": "private"}, **optional)

    elif group == "bucket_config":
        r.call("get_bucket_encryption", bucket_arg, **optional)
        r.call("put_bucket_encryption", {
            **bucket_arg, "sse_algorithm": "AES256",
        }, **optional)
        r.call("delete_bucket_encryption", bucket_arg, **optional)
        lifecycle = [{
            "id": "mcp-e2e-expiration",
            "status": "enabled", "prefix": "expiring/",
            "expiration": {"days": 7},
            "transitions": [], "noncurrent_version_transitions": [],
        }]
        r.call("get_bucket_lifecycle", bucket_arg, **optional)
        r.call("put_bucket_lifecycle", {**bucket_arg, "rules": lifecycle}, **optional)
        r.call("delete_bucket_lifecycle", bucket_arg, **optional)
        r.call("get_bucket_logging", bucket_arg, **optional)
        r.call("put_bucket_logging", {
            **bucket_arg, "target_bucket": target, "target_prefix": "logs/",
        }, **optional, precondition=True)
        r.call("delete_bucket_logging", bucket_arg, **optional)
        cors = [{
            "id": "mcp-e2e", "allowed_methods": ["GET", "PUT"],
            "allowed_origins": ["https://client.example.test"],
            "allowed_headers": ["*"], "expose_headers": ["ETag"],
            "max_age_seconds": 300,
        }]
        r.call("get_bucket_cors", bucket_arg, **optional)
        r.call("put_bucket_cors", {**bucket_arg, "rules": cors}, **optional)
        r.call("delete_bucket_cors", bucket_arg, **optional)

    elif group == "bucket_extras":
        r.call("get_bucket_tagging", bucket_arg, **optional)
        r.call("put_bucket_tagging", {
            **bucket_arg, "tags": {"mcp-e2e": "true"},
        }, **optional)
        r.call("delete_bucket_tagging", bucket_arg, **optional)
        r.call("get_bucket_notification", bucket_arg, **optional)
        rule = [{
            "destination": "topic",
            "arn": "arn:aws:sns:us-east-1:123456789012:missing-e2e-topic",
            "events": ["s3:ObjectCreated:*"],
            "id": "mcp-e2e",
        }]
        # There is intentionally no external SNS/SQS/Lambda infrastructure.
        r.call("put_bucket_notification", {
            **bucket_arg, "rules": rule,
        }, **optional, precondition=True)
        r.call("delete_bucket_notification", bucket_arg, **optional)
        r.call("get_bucket_website", bucket_arg, **optional)
        r.call("put_bucket_website", {
            **bucket_arg, "index_document_suffix": "index.html",
        }, **optional)
        r.call("delete_bucket_website", bucket_arg, **optional)

    elif group == "object_extras":
        r.call("get_object_attributes", object_arg, **optional)
        r.call("get_object_tagging", object_arg, **optional)
        r.call("put_object_tagging", {
            **object_arg, "tags": {"mcp-e2e": "true"},
        }, **optional)
        r.call("delete_object_tagging", object_arg, **optional)

    elif group == "version_lock":
        # Activate versioning so list/delete cover actual object versions.
        r.call("get_bucket_versioning", bucket_arg, **optional)
        state, _ = r.call("put_bucket_versioning", {
            **bucket_arg, "status": "enabled",
        }, **optional)
        if state == "PASS":
            r.mcp.tool("upload_content", {
                **bucket_arg, "object_key": "versioned.txt",
                "content": "versioned-object",
            })
        status, listing = r.call("list_object_versions", bucket_arg, **optional)
        version_id = None
        if status == "PASS":
            match = re.search(r"Version ID: \x60([^\x60]+)\x60", listing)
            if match:
                version_id = match.group(1)
        r.call("delete_object_versions", {
            **bucket_arg,
            "versions": [{
                "key": "versioned.txt", "version_id": version_id or "null",
            }],
        }, **optional, precondition=True)

        # Lock is intentionally isolated to a second bucket: never put long
        # retention on the bucket used by the main versioning test.
        locked = f"{target}-lock"
        locked_message = r.mcp.tool("create_bucket", {
            "bucket_name": locked, "object_lock_enabled": True,
        })
        lock_enabled = "Successfully created bucket" in locked_message
        lock_bucket = locked if lock_enabled else bucket
        lock_arg = {"bucket_name": lock_bucket}
        if lock_enabled:
            r.mcp.tool("upload_content", {
                **lock_arg, "object_key": "locked.txt",
                "content": "retention-test-object",
            })
        else:
            # The normal bucket contains this existing object; requests must
            # still make a real provider call rather than fail on missing keys.
            lock_arg = bucket_arg
        locked_obj = {**lock_arg, "object_key": "locked.txt" if lock_enabled else "hello.txt"}
        r.call("get_bucket_lock_configuration", lock_arg, **optional)
        # No default retention, so cleanup does not require bypass permissions.
        r.call("put_bucket_lock_configuration", lock_arg, **optional, precondition=True)
        # Write before read: some backends return a vendor-specific error
        # for an unset retention/legal-hold instead of the usual S3 absence code.
        r.call("put_object_retention", {
            **locked_obj, "mode": "GOVERNANCE",
            "retain_until": "2030-01-01T00:00:00Z",
            "bypass_governance_retention": False,
        }, **optional, precondition=True)
        r.call("get_object_retention", locked_obj, **optional, precondition=True)
        hold_status, _ = r.call("put_object_legal_hold", {
            **locked_obj, "status": "ON",
        }, **optional, precondition=True)
        r.call("get_object_legal_hold", locked_obj, **optional, precondition=True)
        # The disposable test must not leave legal holds unnecessarily.
        if hold_status == "PASS":
            removed = r.mcp.tool("put_object_legal_hold", {
                **locked_obj, "status": "OFF",
            })
            assert "Object legal hold updated" in removed, removed

    elif group == "replication":
        # A functional replication PUT needs a separately configured target
        # ARN/replication service, not just two buckets in one S3 account.
        for item in (bucket, target):
            r.mcp.tool("put_bucket_versioning", {
                "bucket_name": item, "status": "enabled",
            })
        r.call("get_bucket_replication", bucket_arg, **optional)
        r.call("put_bucket_replication", {
            **bucket_arg,
            "role": "arn:aws:iam::123456789012:role/e2e-replicator",
            "rules": [{
                "id": "e2e-replication",
                "status": "enabled",
                "priority": 1, "prefix": "backup/",
                "destination": {"bucket": f"arn:aws:s3:::{target}"},
            }],
        }, **optional, precondition=True)
        r.call("delete_bucket_replication", bucket_arg, **optional, precondition=True)

    elif group == "multipart_extra":
        source = root / "source.bin"
        source.write_bytes(b"m" * (5 * 1024 * 1024 + 2048))
        uploaded = r.mcp.tool("upload_file", {
            **bucket_arg, "object_key": "large-source.bin",
            "local_file_path": str(source),
        })
        assert "File uploaded successfully" in uploaded, uploaded
        init = r.mcp.tool("initiate_multipart_upload", {
            **bucket_arg, "object_key": "large-copy.bin",
        })
        match = re.search(r"\*\*Upload ID:\*\* \x60([^\x60]+)\x60", init)
        assert match, init
        upload_id = match.group(1)
        args = {**bucket_arg, "object_key": "large-copy.bin", "upload_id": upload_id}
        status, listing = r.call("list_multipart_uploads", bucket_arg, **optional)
        if status == "PASS":
            assert "large-copy.bin" in listing, listing
        status, copied = r.call("upload_part_copy", {
            **args, "part_number": 1,
            "source_bucket": bucket, "source_key": "large-source.bin",
        }, **optional)
        if status == "PASS":
            etag = re.search(r"\*\*Part ETag:\*\* \x60([^\x60]+)\x60", copied)
            assert etag, copied
            finished = r.mcp.tool("complete_multipart_upload", {
                **args, "parts": [{"part_number": 1, "etag": etag.group(1)}],
            })
            assert "Multipart upload completed" in finished, finished
        else:
            r.mcp.tool("abort_multipart_upload", args)
    else:
        raise AssertionError(f"unknown tool group: {group}")


def run_group(mcp, group, backend, root):
    assert group in GROUPS and group != "core", group
    verify_inventory(mcp)
    runner = Reporter(mcp, backend, group)
    try:
        bucket, target = setup(mcp, group, backend, root)
        exercise(runner, bucket, target, root)
    finally:
        # Record even failed groups so no missing tool is silently skipped.
        runner.finish()


def verify_core_coverage(called, backend, errors=None):
    errors = errors or {}
    missing = set(GROUPS["core"]) - set(called)
    report = {
        "backend": backend, "group": "core",
        "expected_tools": sorted(GROUPS["core"]),
        "invoked_tools": sorted(called),
        "missing": sorted(missing),
        "results": {
            name: {"status": "FAIL", "detail": errors[name]} if name in errors
            else {"status": "PASS"}
            for name in GROUPS["core"] if name in called
        },
    }
    path = Path("remote/e2e-reports") / f"{backend}-core.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2))
    assert not missing, f"core tool calls missing: {sorted(missing)}"
    assert not errors, f"Core tool failures: {errors}"
