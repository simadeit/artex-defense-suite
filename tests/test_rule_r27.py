"""R27 클라우드 탐지 룰 합성 CloudTrail 테스트.

모든 이벤트는 100% 합성(문서용 예약 IP, 가짜 계정 ID)이며 외부 통신은 없다.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHIELD = ROOT / "artex-shield"
RULES = SHIELD / "rules" / "sigma"
THRESHOLDS = SHIELD / "config" / "thresholds.example.yaml"

if str(SHIELD) not in sys.path:
    sys.path.insert(0, str(SHIELD))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.detector import SigmaDetector, load_sigma_rules  # noqa: E402
from engine.normalize import normalize_cloudtrail  # noqa: E402


def _rec(event_name, source, params=None, error=None):
    rec = {
        "eventTime": "2026-12-29T00:00:00Z",
        "eventName": event_name,
        "eventSource": source,
        "sourceIPAddress": "203.0.113.10",
        "userIdentity": {"arn": "arn:aws:iam::111122223333:user/synthetic-operator"},
        "recipientAccountId": "111122223333",
        "requestParameters": params or {},
    }
    if error:
        rec["errorCode"] = error
    return rec


def _detect(records):
    result = normalize_cloudtrail(json.dumps({"Records": records}))
    detector = SigmaDetector(rules_dir=RULES, thresholds_path=THRESHOLDS)
    return {a.rule_id for a in detector.evaluate_events(result.events)}


def test_rule_file_exists_and_requires_hitl():
    rules = {r["id"]: r for r in load_sigma_rules(RULES)}
    assert len(rules) == 25
    assert rules["R27"]["status"] == "experimental"
    assert rules["R27"]["requires_hitl"] is True
    assert rules["R27"]["detection"]["condition"] == "selection"


def test_health_and_triage_entries_exist():
    from artex_shield.ai_triage import RULE_PLAYBOOKS
    from artex_shield.health_report import RULE_PLAIN_TRANSLATIONS

    assert "R27" in RULE_PLAIN_TRANSLATIONS
    assert "R27" in RULE_PLAYBOOKS


def test_r27_public_exposure_detected():
    ids = _detect([
        _rec("AuthorizeSecurityGroupIngress", "ec2.amazonaws.com",
             {"ipPermissions": {"items": [{"ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}),
        _rec("PutBucketPolicy", "s3.amazonaws.com",
             {"bucketName": "synthetic-bucket",
              "bucketPolicy": {"Statement": [{"Effect": "Allow", "Principal": "*",
                                              "Action": "s3:GetObject"}]}}),
        _rec("ModifySnapshotAttribute", "ec2.amazonaws.com",
             {"createVolumePermission": {"add": {"items": [{"group": "all"}]}}}),
    ])
    assert "R27" in ids


def test_normal_changes_not_detected():
    ids = _detect([
        # 내부 CIDR만 개방
        _rec("AuthorizeSecurityGroupIngress", "ec2.amazonaws.com",
             {"ipPermissions": {"items": [{"ipRanges": {"items": [{"cidrIp": "10.0.0.0/8"}]}}]}}),
        # 설명에만 0.0.0.0/0이 적힌 내부 개방
        _rec("AuthorizeSecurityGroupIngress", "ec2.amazonaws.com",
             {"ipPermissions": {"items": [{"ipRanges": {"items": [
                 {"cidrIp": "10.0.0.0/8", "description": "was 0.0.0.0/0 before"}]}}]}}),
        # 비공개 버킷 정책 (특정 계정 Principal)
        _rec("PutBucketPolicy", "s3.amazonaws.com",
             {"bucketName": "synthetic-bucket",
              "bucketPolicy": {"Statement": [{"Effect": "Allow",
                                              "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
                                              "Action": "s3:GetObject"}]}}),
        # Deny 퍼블릭 정책은 하드닝이지 노출이 아님
        _rec("PutBucketPolicy", "s3.amazonaws.com",
             {"bucketName": "synthetic-bucket",
              "bucketPolicy": {"Statement": [{"Effect": "Deny", "Principal": "*",
                                              "Action": "s3:*"}]}}),
        # 조건부 허용(SourceOrg)은 퍼블릭 노출이 아님
        _rec("PutBucketPolicy", "s3.amazonaws.com",
             {"bucketName": "synthetic-bucket",
              "bucketPolicy": {"Statement": [{"Effect": "Allow", "Principal": "*",
                                              "Action": "s3:GetObject",
                                              "Condition": {"StringEquals": {"aws:SourceOrg": "o-synthetic"}}}]}}),
        # 특정 계정에만 스냅샷 공유 / 공개 공유 해제(remove)는 하드닝
        _rec("ModifySnapshotAttribute", "ec2.amazonaws.com",
             {"createVolumePermission": {"add": {"items": [{"userId": "444455556666"}]}}}),
        _rec("ModifySnapshotAttribute", "ec2.amazonaws.com",
             {"createVolumePermission": {"remove": {"items": [{"group": "all"}]}}}),
    ])
    assert "R27" not in ids
