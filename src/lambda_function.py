"""SiteGuard: serverless PPE (safety gear) compliance checker on AWS.

Flow: a site photo is uploaded to S3 (folder = site name, e.g. plant-a/cam1.jpg)
-> this Lambda runs -> Amazon Rekognition detects each person and the safety
gear they wear -> SiteGuard decides who is missing required gear -> the result
is saved to DynamoDB.

Two handlers live in this file:
- lambda_handler: triggered by S3 uploads, checks the photo and saves the result.
                  Can also rescan a whole folder when invoked with {"action": "rescan"}.
- api_handler:  behind API Gateway, returns recent checks and a compliance
                summary per site.
"""

import json
import os
import urllib.parse
from collections import defaultdict
from decimal import Decimal

import boto3
from botocore.exceptions import ClientError

TABLE_NAME = os.environ.get("TABLE_NAME", "safety_checks")
MIN_CONFIDENCE = float(os.environ.get("MIN_CONFIDENCE", "80"))
# Filters against false detections: Rekognition sometimes reports extra "people"
# (background shapes, partial bodies, reflections).
PERSON_MIN_CONFIDENCE = float(os.environ.get("PERSON_MIN_CONFIDENCE", "90"))
MIN_PERSON_SIZE = float(os.environ.get("MIN_PERSON_SIZE", "0.01"))  # share of the image area
# Which gear is required, e.g. "HEAD_COVER" for a helmet-only site,
# or "HEAD_COVER,FACE_COVER,HAND_COVER" for a food factory.
REQUIRED = [
    g.strip() for g in os.environ.get("REQUIRED_PPE", "HEAD_COVER").split(",") if g.strip()
]

# Optional email alerts: set TOPIC_ARN to an SNS topic to get an email on every violation.
TOPIC_ARN = os.environ.get("TOPIC_ARN", "")

rekognition = boto3.client("rekognition")
sns = boto3.client("sns")
table = boto3.resource("dynamodb").Table(TABLE_NAME)

SUPPORTED = {"png", "jpg", "jpeg"}

# Which body parts each type of gear must cover.
GEAR_BODY_PARTS = {
    "HEAD_COVER": ["HEAD"],
    "FACE_COVER": ["FACE"],
    "HAND_COVER": ["LEFT_HAND", "RIGHT_HAND"],
}
GEAR_NAMES = {"HEAD_COVER": "helmet", "FACE_COVER": "face mask", "HAND_COVER": "gloves"}


# ---------- S3-triggered check ----------

def lambda_handler(event, context):
    # Manual rescan from the Lambda console "Test" button:
    # {"action": "rescan", "bucket": "your-bucket", "prefix": "plant-a/"}
    if event.get("action") == "rescan":
        return rescan(event["bucket"], event.get("prefix", ""))

    results = []
    for record in event.get("Records", []):
        bucket = record["s3"]["bucket"]["name"]
        key = urllib.parse.unquote_plus(record["s3"]["object"]["key"])
        etag = record["s3"]["object"].get("eTag", "")
        results.append(check_photo(bucket, key, etag))
    print(json.dumps({"processed": results}))  # shows each result in CloudWatch logs
    return {"processed": results}


def rescan(bucket, prefix):
    """Re-check every photo under a prefix with the current rules, overwriting old results."""
    s3 = boto3.client("s3")
    results = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if obj["Key"].endswith("/"):
                continue  # skip folder markers
            results.append(check_photo(bucket, obj["Key"], obj["ETag"].strip('"'), force=True))
    print(json.dumps({"rescanned": results}))
    return {"rescanned": len(results), "results": results}


def check_photo(bucket, key, etag, force=False):
    # Same file + same content = same id, so a repeated S3 event never creates a duplicate.
    photo_id = f"{key}#{etag}"
    site = key.split("/")[0] if "/" in key else "unassigned"
    item = {"photo_id": photo_id, "s3_key": key, "site": site, "required_ppe": REQUIRED}

    ext = key.rsplit(".", 1)[-1].lower()
    if ext not in SUPPORTED:
        item.update(status="failed", error=f"Unsupported file type: .{ext} (use PNG or JPG)")
    else:
        try:
            response = rekognition.detect_protective_equipment(
                Image={"S3Object": {"Bucket": bucket, "Name": key}}
            )
            item.update(evaluate(response.get("Persons", [])))
        except ClientError as e:
            item.update(status="failed", error=str(e))
            print(f"Rekognition error for {key}: {e}")

    if force:  # rescan: always overwrite with the latest result (no alerts, to avoid spam)
        table.put_item(Item=to_dynamo(item))
        return {"photo_id": photo_id, "result": item["status"]}

    try:
        # Write once per photo, but let a previously failed photo be retried.
        table.put_item(
            Item=to_dynamo(item),
            ConditionExpression="attribute_not_exists(photo_id) OR #s = :failed",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":failed": "failed"},
        )
    except ClientError as e:
        if e.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
        return {"photo_id": photo_id, "result": "duplicate, skipped"}

    # Alert only after the result is saved for the first time, so duplicates never re-alert.
    if item["status"] == "violation":
        send_alert(item)

    return {"photo_id": photo_id, "result": item["status"]}


def send_alert(item):
    """Email the safety team through SNS. An alert failure never breaks the check itself."""
    if not TOPIC_ARN:
        return
    lines = [
        f"Site: {item['site']}",
        f"Photo: {item['s3_key']}",
        f"People checked: {item['people_count']}, missing required gear: {item['violation_count']}",
        "",
    ]
    for p in item["people"]:
        if p["missing"]:
            lines.append(f"- Person {p['person_id']}: missing {', '.join(p['missing'])}")
    try:
        sns.publish(
            TopicArn=TOPIC_ARN,
            Subject=f"SiteGuard: safety violation at {item['site']}"[:100],
            Message="\n".join(lines),
        )
    except ClientError as e:
        print(f"Alert failed for {item['s3_key']}: {e}")


# ---------- Compliance rules ----------

def evaluate(persons):
    """Decide, for every person in the photo, which required gear is missing."""
    kept = [p for p in persons if is_real_person(p)]
    people = [check_person(p) for p in kept]

    violations = [p for p in people if p["missing"]]
    unclear = [p for p in people if not p["missing"] and (p["uncertain"] or p["not_visible"])]

    if not people:
        status = "no_people"
    elif violations:
        status = "violation"
    elif unclear:
        status = "needs_review"  # gear can't be confirmed: low confidence or body part hidden
    else:
        status = "compliant"

    return {
        "status": status,
        "people_count": len(people),
        "ignored_detections": len(persons) - len(kept),
        "violation_count": len(violations),
        "review_count": len(unclear),
        "people": people,
    }


def is_real_person(person):
    """Keep a detection only if it is confident, big enough, and has a visible body part."""
    box = person.get("BoundingBox", {})
    area = box.get("Width", 0) * box.get("Height", 0)
    return (
        person.get("Confidence", 0) >= PERSON_MIN_CONFIDENCE
        and area >= MIN_PERSON_SIZE
        and len(person.get("BodyParts", [])) > 0
    )


def check_person(person):
    parts = {bp["Name"]: bp for bp in person.get("BodyParts", [])}
    missing, uncertain, not_visible, wearing = [], [], [], []

    for gear in REQUIRED:
        name = GEAR_NAMES.get(gear, gear)
        needed = GEAR_BODY_PARTS.get(gear, [])
        visible = [part for part in needed if part in parts]
        if not visible:
            not_visible.append(name)
            continue
        results = [gear_status(parts[part], gear) for part in visible]
        if "no" in results:
            missing.append(name)
        elif "uncertain" in results:
            uncertain.append(name)
        else:
            wearing.append(name)

    return {
        "person_id": person.get("Id"),
        "box": person.get("BoundingBox", {}),  # where the person is in the photo
        "wearing": wearing,
        "missing": missing,
        "uncertain": uncertain,
        "not_visible": not_visible,
    }


def gear_status(body_part, gear):
    """Return 'yes', 'no' or 'uncertain' for one body part.

    'yes'       : gear found AND covering the body part, both above MIN_CONFIDENCE.
    'uncertain' : something was found, but below MIN_CONFIDENCE (e.g. a helmet cut
                  off at the photo edge). A human should check, so it's not a violation.
    'no'        : no gear of this type was found on the body part at all.
    """
    found = [eq for eq in body_part.get("EquipmentDetections", []) if eq.get("Type") == gear]
    if not found:
        return "no"
    for eq in found:
        covers = eq.get("CoversBodyPart", {})
        if (
            eq.get("Confidence", 0) >= MIN_CONFIDENCE
            and covers.get("Value")
            and covers.get("Confidence", 0) >= MIN_CONFIDENCE
        ):
            return "yes"
    # Confidently detected but confidently NOT covering (e.g. mask on the chin) = violation.
    for eq in found:
        covers = eq.get("CoversBodyPart", {})
        if (
            eq.get("Confidence", 0) >= MIN_CONFIDENCE
            and covers.get("Value") is False
            and covers.get("Confidence", 0) >= MIN_CONFIDENCE
        ):
            return "no"
    return "uncertain"


def to_dynamo(value):
    # DynamoDB does not accept Python floats; convert them to Decimal.
    return json.loads(json.dumps(value), parse_float=Decimal)


# ---------- API Gateway: recent checks + compliance per site ----------

def api_handler(event, context):
    items = table.scan(Limit=200).get("Items", [])
    items.sort(key=lambda i: i.get("s3_key", ""))

    sites = defaultdict(lambda: {"photos": 0, "people": 0, "violations": 0})
    for i in items:
        if i.get("status") == "failed":
            continue
        s = sites[i.get("site", "unassigned")]
        s["photos"] += 1
        s["people"] += int(i.get("people_count", 0))
        s["violations"] += int(i.get("violation_count", 0))
    for s in sites.values():
        s["compliance_rate"] = (
            round(100 * (s["people"] - s["violations"]) / s["people"], 1) if s["people"] else None
        )

    body = {"sites": sites, "checks": items}
    return {
        "statusCode": 200,
        "headers": {"Content-Type": "application/json", "Access-Control-Allow-Origin": "*"},
        "body": json.dumps(body, default=lambda d: float(d) if isinstance(d, Decimal) else str(d)),
    }
