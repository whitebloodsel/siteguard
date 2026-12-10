"""Unit tests for SiteGuard. They mock AWS, so they run offline: `pytest`"""

import json
import os
import sys
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

# Fake credentials so the tests never touch a real AWS account or your local sign-in.
os.environ["AWS_ACCESS_KEY_ID"] = "testing"
os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
os.environ["AWS_SESSION_TOKEN"] = "testing"
os.environ["AWS_DEFAULT_REGION"] = "ap-southeast-2"
os.environ.pop("AWS_PROFILE", None)
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import lambda_function as lf  # noqa: E402


# ---------- helpers that build Rekognition-shaped responses ----------

def gear(kind, conf=99.0, covers=True, covers_conf=99.0):
    return {"Type": kind, "Confidence": conf,
            "CoversBodyPart": {"Value": covers, "Confidence": covers_conf}}


def part(name, *equipment):
    return {"Name": name, "Confidence": 99.0, "EquipmentDetections": list(equipment)}


def person(pid, *parts, conf=99.9, width=0.2, height=0.5):
    return {"Id": pid, "Confidence": conf,
            "BoundingBox": {"Width": width, "Height": height, "Left": 0.1, "Top": 0.1},
            "BodyParts": list(parts)}


def s3_event(key, etag="abc123"):
    return {"Records": [{"s3": {"bucket": {"name": "test-bucket"},
                                "object": {"key": key, "eTag": etag}}}]}


@pytest.fixture(autouse=True)
def mocked_aws(monkeypatch):
    monkeypatch.setattr(lf, "table", MagicMock())
    monkeypatch.setattr(lf, "rekognition", MagicMock())
    monkeypatch.setattr(lf, "sns", MagicMock())
    monkeypatch.setattr(lf, "TOPIC_ARN", "arn:aws:sns:ap-southeast-2:123456789012:siteguard-alerts")
    monkeypatch.setattr(lf, "REQUIRED", ["HEAD_COVER"])
    monkeypatch.setattr(lf, "MIN_CONFIDENCE", 80.0)


def run(persons, key="plant-a/cam1.jpg"):
    lf.rekognition.detect_protective_equipment.return_value = {"Persons": persons}
    result = lf.lambda_handler(s3_event(key), None)
    return result["processed"][0]["result"], lf.table.put_item.call_args.kwargs["Item"]


# ---------- compliance rules ----------

def test_worker_with_helmet_is_compliant():
    status, item = run([person(0, part("HEAD", gear("HEAD_COVER")))])
    assert status == "compliant"
    assert item["people"][0]["wearing"] == ["helmet"]


def test_worker_without_helmet_is_violation():
    status, item = run([person(0, part("HEAD"))])
    assert status == "violation"
    assert item["people"][0]["missing"] == ["helmet"]


def test_helmet_detected_but_not_on_head_is_violation():
    status, _ = run([person(0, part("HEAD", gear("HEAD_COVER", covers=False)))])
    assert status == "violation"


def test_low_confidence_helmet_needs_review_not_violation():
    # Like a helmet cut off at the photo edge: seen, but only 63.6% sure.
    status, item = run([person(0, part("HEAD", gear("HEAD_COVER", conf=63.6)))])
    assert status == "needs_review"
    assert item["people"][0]["uncertain"] == ["helmet"]
    assert item["violation_count"] == 0


def test_hidden_body_part_needs_review(monkeypatch):
    monkeypatch.setattr(lf, "REQUIRED", ["HEAD_COVER", "FACE_COVER"])
    status, item = run([person(0, part("HEAD", gear("HEAD_COVER")))])  # face not visible
    assert status == "needs_review"
    assert item["people"][0]["not_visible"] == ["face mask"]


def test_mask_on_chin_is_violation(monkeypatch):
    monkeypatch.setattr(lf, "REQUIRED", ["FACE_COVER"])
    status, _ = run([person(0, part("FACE", gear("FACE_COVER", covers=False)))])
    assert status == "violation"


def test_mixed_group_counts_each_person():
    status, item = run([
        person(0, part("HEAD", gear("HEAD_COVER"))),
        person(1, part("HEAD")),
        person(2, part("HEAD", gear("HEAD_COVER"))),
    ])
    assert status == "violation"
    assert (item["people_count"], item["violation_count"]) == (3, 1)


# ---------- filtering false detections ----------

def test_false_detections_are_ignored_and_counted():
    status, item = run([
        person(0, part("HEAD", gear("HEAD_COVER"))),
        person(1, part("HEAD"), conf=70),                 # not confident it's a person
        person(2, part("HEAD"), width=0.05, height=0.1),  # tiny background shape
        person(3),                                        # no body parts at all
    ])
    assert status == "compliant"
    assert (item["people_count"], item["ignored_detections"]) == (1, 3)


def test_photo_without_people():
    status, _ = run([])
    assert status == "no_people"


# ---------- reliability ----------

def test_site_comes_from_folder_name():
    _, item = run([], key="plant-b/line2.jpg")
    assert item["site"] == "plant-b"


def test_unsupported_file_is_saved_as_failed_without_calling_rekognition():
    lf.lambda_handler(s3_event("plant-a/notes.pdf"), None)
    assert lf.table.put_item.call_args.kwargs["Item"]["status"] == "failed"
    lf.rekognition.detect_protective_equipment.assert_not_called()


def test_rekognition_error_is_saved_as_failed():
    lf.rekognition.detect_protective_equipment.side_effect = ClientError(
        {"Error": {"Code": "InvalidImageFormatException", "Message": "bad image"}}, "Detect")
    lf.lambda_handler(s3_event("plant-a/cam1.jpg"), None)
    assert lf.table.put_item.call_args.kwargs["Item"]["status"] == "failed"


def test_duplicate_event_is_skipped():
    lf.rekognition.detect_protective_equipment.return_value = {"Persons": []}
    lf.table.put_item.side_effect = ClientError(
        {"Error": {"Code": "ConditionalCheckFailedException", "Message": ""}}, "PutItem")
    result = lf.lambda_handler(s3_event("plant-a/cam1.jpg"), None)
    assert result["processed"][0]["result"] == "duplicate, skipped"


def test_rescan_overwrites_every_photo_in_folder():
    lf.rekognition.detect_protective_equipment.return_value = {"Persons": []}
    fake_s3 = MagicMock()
    fake_s3.get_paginator.return_value.paginate.return_value = [{"Contents": [
        {"Key": "plant-a/", "ETag": '"x"'},          # folder marker, skipped
        {"Key": "plant-a/cam1.jpg", "ETag": '"a1"'},
        {"Key": "plant-a/cam2.jpg", "ETag": '"b2"'},
    ]}]
    with patch.object(lf.boto3, "client", return_value=fake_s3):
        result = lf.lambda_handler({"action": "rescan", "bucket": "b", "prefix": "plant-a/"}, None)
    assert result["rescanned"] == 2
    for call in lf.table.put_item.call_args_list:
        assert "ConditionExpression" not in call.kwargs  # rescan overwrites


# ---------- email alerts ----------

def test_violation_sends_one_email_alert():
    run([person(0, part("HEAD", gear("HEAD_COVER"))), person(1, part("HEAD"))], key="plant-a/cam9.jpg")
    lf.sns.publish.assert_called_once()
    kwargs = lf.sns.publish.call_args.kwargs
    assert "plant-a" in kwargs["Subject"]
    assert "Person 1: missing helmet" in kwargs["Message"]


def test_compliant_photo_sends_no_alert():
    run([person(0, part("HEAD", gear("HEAD_COVER")))])
    lf.sns.publish.assert_not_called()


def test_duplicate_event_does_not_alert_twice():
    lf.rekognition.detect_protective_equipment.return_value = {"Persons": [person(0, part("HEAD"))]}
    lf.table.put_item.side_effect = ClientError(
        {"Error": {"Code": "ConditionalCheckFailedException", "Message": ""}}, "PutItem")
    lf.lambda_handler(s3_event("plant-a/cam1.jpg"), None)
    lf.sns.publish.assert_not_called()


def test_alert_failure_does_not_break_the_check():
    lf.sns.publish.side_effect = ClientError({"Error": {"Code": "AuthorizationError", "Message": ""}}, "Publish")
    status, _ = run([person(0, part("HEAD"))])
    assert status == "violation"


def test_no_topic_configured_means_no_alert(monkeypatch):
    monkeypatch.setattr(lf, "TOPIC_ARN", "")
    run([person(0, part("HEAD"))])
    lf.sns.publish.assert_not_called()


# ---------- API ----------

def test_api_reports_compliance_rate_per_site():
    from decimal import Decimal
    lf.table.scan.return_value = {"Items": [
        {"site": "plant-a", "status": "compliant", "people_count": Decimal(2), "violation_count": Decimal(0), "s3_key": "a"},
        {"site": "plant-a", "status": "violation", "people_count": Decimal(2), "violation_count": Decimal(1), "s3_key": "b"},
        {"site": "plant-b", "status": "failed", "s3_key": "c"},
    ]}
    body = json.loads(lf.api_handler({}, None)["body"])
    assert body["sites"]["plant-a"]["compliance_rate"] == 75.0
    assert "plant-b" not in body["sites"]  # failed checks don't count