#!/usr/bin/env python3

"""
Classify each control by who owns it under the shared responsibility model,
and prove the classification against live configuration.
"""

import boto3
import json
import os
import sys

from botocore.exceptions import ClientError

# Select AWS / LocalStack endpoint
endpoint = os.getenv(
    "AWS_ENDPOINT_URL",
    "http://localhost:4566"
)

# Create AWS service clients
s3, ec2, rds, iam = (
    boto3.client(x, endpoint_url=endpoint)
    for x in ("s3", "ec2", "rds", "iam")
)

# Store audit findings
findings = []


# Reusable check function
def check(control, owner, ok, evidence):
    findings.append({
        "control": control,
        "owner": owner,
        "state": "OK" if ok else "FINDING",
        "evidence": evidence
    })


# --------------------------------------------------
# PART 1: S3 PUBLIC ACCESS CHECK
# --------------------------------------------------

for b in s3.list_buckets()["Buckets"]:

    name = b["Name"]

    try:
        pab = s3.get_public_access_block(
            Bucket=name
        )["PublicAccessBlockConfiguration"]

        blocked = all(pab.values())

    except ClientError:
        blocked = False

    check(
        f"s3://{name} public access block",
        "CUSTOMER",
        blocked,
        f"BlockPublicAccess={'all' if blocked else 'INCOMPLETE'}"
    )


# --------------------------------------------------
# PART 2: IAM ACCESS KEY CHECK
# --------------------------------------------------

for u in iam.list_users()["Users"]:

    keys = iam.list_access_keys(
        UserName=u["UserName"]
    )["AccessKeyMetadata"]

    check(
        f"user {u['UserName']} static keys",
        "CUSTOMER",
        not keys,
        f"{len(keys)} long-lived access key(s)"
    )


# --------------------------------------------------
# PART 3: EC2 PATCHGROUP TAG CHECK
# --------------------------------------------------

for i in ec2.describe_instances()["Reservations"]:

    for inst in i["Instances"]:

        iid = inst["InstanceId"]

        patched = any(
            t.get("Key") == "PatchGroup"
            for t in inst.get("Tags", [])
        )

        check(
            f"{iid} guest OS patching",
            "CUSTOMER (IaaS)",
            patched,
            "in a patch group"
            if patched
            else "no patch group -- you own this OS"
        )


# --------------------------------------------------
# PART 4: RDS MANAGED DATABASE CHECK
# --------------------------------------------------

try:

    for db in rds.describe_db_instances()["DBInstances"]:

        check(
            f"{db['DBInstanceIdentifier']} engine patching",
            "PROVIDER (managed)",
            True,
            f"auto minor upgrade={db['AutoMinorVersionUpgrade']}"
        )

except ClientError:

    check(
        "rds managed engine patching",
        "PROVIDER (managed)",
        True,
        "managed service (skipped on LocalStack Community tier)"
    )


# --------------------------------------------------
# PART 5: PROVIDER RESPONSIBILITY
# --------------------------------------------------

check(
    "hypervisor isolation",
    "PROVIDER",
    True,
    "not customer-configurable -- by design"
)

check(
    "datacentre power and cooling",
    "PROVIDER",
    True,
    "not customer-configurable"
)


# --------------------------------------------------
# PART 6: PRINT AUDIT RESULTS
# --------------------------------------------------

print(json.dumps(findings, indent=2))


# --------------------------------------------------
# PART 7: FILTER FINDINGS
# --------------------------------------------------

open_findings = [
    f for f in findings
    if f["state"] == "FINDING"
]


# Print finding count
print(
    f"\n{len(open_findings)} finding(s), ALL customer-owned by construction.",
    file=sys.stderr
)


# Exit status
sys.exit(1 if open_findings else 0)# Python code goes here
