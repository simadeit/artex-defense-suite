# ARTEX-Shield 표준 보안 생태계 연동 가이드 (ECS / Wazuh)

ARTEX-Shield는 경보를 **Elastic Common Schema(ECS) 호환 JSONL**로 로컬 파일에 내보냅니다.
외부로 직접 전송하지 않으며, 수집은 각 조직이 운영하는 로컬 에이전트(Filebeat, Wazuh agent 등)가 파일을 읽어 수행합니다.

## 내보내기
```bash
python3 -m artex_shield detect --logs events.jsonl --out-dir out --ecs
# 결과: out/alerts.ecs.jsonl
```

## 주요 필드 매핑
| ARTEX-Shield 경보 | ECS 필드 | 비고 |
|---|---|---|
| timestamp | @timestamp | 원본 이벤트 시각 |
| rule_id / title | rule.id / rule.name | |
| level | event.severity, wazuh_rule_level | low=4, medium=7, high=10, critical=13 |
| src_ip | source.ip | |
| host | host.name | |
| evidence_summary | message | |
| requires_hitl | event.action | true → requires_hitl_review |
| 룰 tags의 attack.tXXXX | threat.technique.id | 태그가 없으면 생략 |

## Wazuh 로컬 파일 수집 예시 (사용자 환경에서 설정)
```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/artex-shield/alerts.ecs.jsonl</location>
</localfile>
```

## 주의
- 경보의 파괴적 대응 권고는 항상 `requires_hitl: true`이며, 연동 측 자동 차단 규칙에 연결하지 마십시오.
- 실제 SIEM 수집 설정·필드 매핑은 조직 환경별로 검증이 필요합니다(현재 로컬 파일 형식 검증만 완료).
