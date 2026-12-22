from __future__ import annotations

from fastapi import APIRouter, HTTPException

from pnm.app import state as S
from pnm.app.models import RuleSetRequest
from pnm.core.mitm.rules import Rule

router = APIRouter(tags=["rules"])

@router.get("/api/rules")
def rules_list():
    rows = []
    for index, rule in enumerate(S.rules.rules):
        item = rule.to_dict()
        item.update(index=index, hits=rule.hits, last_result=rule.last_result)
        rows.append(item)
    return {"rules": rows}


@router.put("/api/rules")
def rules_save(req: RuleSetRequest):
    for item in (req.rules or []):
        if not isinstance(item, dict):
            continue
        action = str(item.get("action") or "").lower()
        host = str(item.get("host") or "").strip()
        enabled = bool(item.get("enable", item.get("enabled", True)))
        if enabled and action == "drop" and not host:
            raise HTTPException(
                400,
                "enabled drop rule with empty host is forbidden (would silence all MITM traffic)",
            )
    prev = list(S.rules.rules)
    try:
        S.rules.rules = [Rule.from_dict(item if isinstance(item, dict) else {}) for item in (req.rules or [])]
        S.rules.save()
    except HTTPException:
        raise
    except Exception as ex:
        S.rules.rules = prev
        S.log(f"rules save FAILED: {ex}")
        raise HTTPException(500, f"rules save failed: {ex}") from ex
    S.log(f"Saved {len(S.rules.rules)} rewrite rules")
    return rules_list()


@router.post("/api/rules/reload")
def rules_reload():
    S.rules.load()
    return rules_list()


@router.post("/api/rules/reset-hits")
def rules_reset_hits():
    S.rules.reset_hits()
    return rules_list()


@router.post("/api/rules/disable-all")
def rules_disable_all():
    for rule in S.rules.rules:
        rule.enable = False
    S.rules.save()
    return rules_list()


