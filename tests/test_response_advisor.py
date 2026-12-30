"""Unit tests for ResponseAdvisorWorkflow."""
import os
import sys
from unittest.mock import MagicMock, patch

_SDK_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _SDK_ROOT not in sys.path:
    sys.path.insert(0, _SDK_ROOT)

from secops_engine_sdk.engine.workflows.response_advisor import ResponseAdvisorWorkflow, _infer_entity_type


def test_infer_entity_type():
    assert _infer_entity_type("80.66.88.146", "GENERICENTITY") == "ADDRESS"
    assert _infer_entity_type("hao.j@cymbalgroup.com", "GENERICENTITY") == "USER"
    assert _infer_entity_type("cym-hq-lt-001.cymbalgroup.com", "GENERICENTITY") == "HOSTNAME"
    assert _infer_entity_type("a" * 64, "GENERICENTITY") == "FILEHASH"
    assert _infer_entity_type("hao.j", "USER") == "USER"


def test_response_advisor_grounding_and_hallucination_filter():
    adapter = MagicMock()
    adapter.project_id = "mock-proj"
    adapter.get_case.return_value = {
        "displayName": "cymbal_hq_identity_okta_helpdesk_vishing_mfa_reset_then_new_factor",
        "environment": "Cymbal Group HQ",
        "priority": "PRIORITY_CRITICAL",
        "stage": "Analysis",
        "status": "OPENED",
    }
    adapter.list_case_alerts.return_value = [
        {
            "name": "projects/p/locations/us/instances/i/cases/25125/caseAlerts/1",
            "displayName": "CYMBAL_HQ_IDENTITY_OKTA_HELPDESK_VISHING",
            "ruleGenerator": "cymbal_hq_identity_okta_helpdesk_vishing_mfa_reset_then_new_factor",
            "ticketId": "de_1234",
            "status": "OPEN",
        }
    ]
    adapter.list_alert_entities.return_value = [
        {"identifier": "hao.j@cymbalgroup.com", "entityType": "GENERICENTITY"},
        {"identifier": "80.66.88.146", "entityType": "ADDRESS"},
    ]
    adapter.get_alert_latest_investigation.return_value = {
        "name": "projects/p/locations/us/instances/i/investigations/inv-1",
        "verdict": "TRUE_POSITIVE",
        "confidence": "HIGH_CONFIDENCE",
        "summary": "Okta helpdesk vishing targeting hao.j@cymbalgroup.com from 80.66.88.146.",
    }
    adapter.list_all_integration_instances.return_value = {
        "integrationInstances": [
            {"integrationIdentifier": "Okta", "identifier": "okta-hq-1", "displayName": "Okta_HQ", "environment": "Cymbal Group HQ", "configured": True, "systemDefault": False},
            {"integrationIdentifier": "Fortigate", "identifier": "fgt-bank-1", "displayName": "FGT_Bank", "environment": "Cymbal Bank", "configured": True, "systemDefault": False},
        ]
    }
    adapter.list_all_integration_actions.return_value = {
        "actions": [
            {"integration": "Okta", "displayName": "Clear Okta User Session", "description": "Clears active sessions", "aiCategories": ["Remediation"], "entityTypes": ["USER"]},
            {"integration": "Okta", "displayName": "Disable User", "description": "Suspends Okta user", "aiCategories": ["Remediation"], "entityTypes": ["USER"]},
            {"integration": "Fortigate", "displayName": "Add Entities To Address Group", "description": "Blocks IP", "aiCategories": ["Remediation"], "entityTypes": ["ADDRESS"]},
        ]
    }
    adapter.get_playbook_menu_cards.return_value = [
        {"identifier": "pb-okta-1", "name": "Cymbal Okta Identity Attack Response", "description": "Okta vishing containment", "environments": ["Cymbal Group HQ"], "isEnabled": True},
    ]
    adapter.get_playbook_full_info.return_value = {
        "identifier": "pb-okta-1",
        "name": "Cymbal Okta Identity Attack Response",
        "description": "Okta vishing containment",
        "environments": ["Cymbal Group HQ"],
        "trigger": {"conditions": [{"value": "cymbal_hq_identity_okta_helpdesk_vishing_mfa_reset_then_new_factor"}]},
        "steps": [
            {"type": "ACTION", "integration": "Okta", "actionName": "Okta_Clear Okta User Session", "instanceName": "Clear Okta sessions"},
        ],
    }

    fake_llm_plan = {
        "threat_classification": "Identity Takeover (Helpdesk Vishing / MFA Reset)",
        "summary": "Revoke Okta sessions and disable compromised admin account.",
        "existing_playbook_recommendation": {
            "match_level": "FULL_MATCH",
            "recommended_playbook_name": "Cymbal Okta Identity Attack Response",
            "recommended_playbook_id": "pb-okta-1",
            "rationale": "Exact trigger rule match covering Okta session revocation.",
            "coverage_gaps": [],
            "should_create_draft_playbook": False,
            "suggested_draft_playbook_name": None,
        },
        "dynamic_response_actions": [
            {
                "step_order": 1,
                "integration": "Okta",
                "action_name": "Clear Okta User Session",
                "target_scope": "All users",
                "target_entities": ["hao.j@cymbalgroup.com"],
                "parameters": {},
                "risk_level": "LOW",
                "reversibility": "REVERSIBLE",
                "rationale": "Terminate attacker session immediately.",
            },
            {
                "step_order": 2,
                "integration": "Fortigate",
                "action_name": "Add Entities To Address Group",
                "target_scope": "All IP addresses",
                "target_entities": ["80.66.88.146"],
                "parameters": {},
                "risk_level": "MEDIUM",
                "reversibility": "REVERSIBLE",
                "rationale": "Should be rejected because Fortigate is not installed in Cymbal Group HQ.",
            },
        ],
        "missing_capabilities": ["No firewall integration installed in Cymbal Group HQ to block 80.66.88.146"],
        "safety_notes": ["Confirm out-of-band with hao.j before re-enrolling MFA."],
    }

    wf = ResponseAdvisorWorkflow(adapter)
    with patch.object(wf, "_call_gemini", return_value=(fake_llm_plan, {"model": "gemini-2.5-flash", "latency_ms": 1200, "total_tokens": 4200})):
        res = wf.execute(case_id="25125")

    assert res["status"] == "SUCCESS"
    assert res["environment"] == "Cymbal Group HQ"
    # Only Okta (2 actions) should be in Cymbal Group HQ catalog; Fortigate (Cymbal Bank only) excluded
    assert res["available_remediation_actions_count"] == 2
    assert len(res["dynamic_response_actions"]) == 1
    assert res["dynamic_response_actions"][0]["instance_id"] == "okta-hq-1"
    assert len(res["rejected_hallucinated_actions"]) == 1
    assert res["rejected_hallucinated_actions"][0]["integration"] == "Fortigate"
    assert res["existing_playbook_recommendation"]["match_level"] == "FULL_MATCH"
