"""
localstack_compat.py — Cloud SOC Lab :: shared LocalStack capability checks.

LocalStack Community doesn't implement the CloudTrail API (it's a Pro feature), so real
trail calls fail with InternalFailure / "not yet implemented". The lab's CloudTrail
*telemetry* is supplied by ingest_cloudtrail.py instead, so scripts should note the gap and
carry on rather than crash. Each script decides what "carry on" means for its own step.
"""
from botocore.exceptions import ClientError


def cloudtrail_unavailable(err: ClientError) -> bool:
    """True if this error means 'CloudTrail API not available in this LocalStack edition'."""
    code = err.response.get("Error", {}).get("Code", "")
    msg = err.response.get("Error", {}).get("Message", "").lower()
    return code in ("InternalFailure", "NotImplemented") or "not yet implemented" in msg or "pro feature" in msg
