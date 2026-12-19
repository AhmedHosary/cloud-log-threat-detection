"""MITRE ATT&CK (Enterprise, cloud) techniques used by rules, scenarios and triage."""
from __future__ import annotations

TECHNIQUES = {
    "T1078.004": "Valid Accounts: Cloud Accounts",
    "T1087.004": "Account Discovery: Cloud Account",
    "T1580": "Cloud Infrastructure Discovery",
    "T1526": "Cloud Service Discovery",
    "T1136.003": "Create Account: Cloud Account",
    "T1098.001": "Account Manipulation: Additional Cloud Credentials",
    "T1098.003": "Account Manipulation: Additional Cloud Roles",
    "T1562.008": "Impair Defenses: Disable or Modify Cloud Logs",
    "T1530": "Data from Cloud Storage",
    "T1496": "Resource Hijacking",
    "T1535": "Unused/Unsupported Cloud Regions",
}

# eventName -> techniques it is evidence for (used by rules and by triage)
EVENT_TECHNIQUES = {
    "GetCallerIdentity": ["T1087.004"],
    "ListUsers": ["T1087.004"],
    "ListRoles": ["T1087.004"],
    "ListAttachedUserPolicies": ["T1087.004"],
    "DescribeInstances": ["T1580"],
    "DescribeRegions": ["T1580"],
    "ListBuckets": ["T1580"],
    "DescribeDBInstances": ["T1580"],
    "ListFunctions": ["T1526"],
    "CreateUser": ["T1136.003"],
    "CreateLoginProfile": ["T1136.003"],
    "CreateAccessKey": ["T1098.001"],
    "AttachUserPolicy": ["T1098.003"],
    "PutUserPolicy": ["T1098.003"],
    "StopLogging": ["T1562.008"],
    "DeleteTrail": ["T1562.008"],
    "PutEventSelectors": ["T1562.008"],
    "UpdateTrail": ["T1562.008"],
    "GetObject": ["T1530"],
    "RunInstances": ["T1496"],
}
