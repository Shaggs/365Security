def build_remediation_plan(intelligence, findings):
    plan = []
    quickwins = intelligence.get("quickWins", []) if isinstance(intelligence, dict) else []

    for q in quickwins:
        key = q.get("key") or "review"
        automatable = key in {"conditional_access"}
        plan.append({
            "source": "Security Readiness",
            "key": key,
            "title": q.get("title") or key,
            "severity": q.get("severity") or "MEDIUM",
            "cost": q.get("cost") or "Review",
            "effort": q.get("effort") or "MEDIUM",
            "detail": q.get("detail") or "",
            "action": q.get("action") or "",
            "mode": "REPORT_ONLY" if automatable else "MANUAL_REVIEW",
            "automatable": automatable,
        })

    for f in findings:
        plan.append({
            "source": "Microsoft Secure Score",
            "key": f.remediation_key or f.control_id or "secure_score_review",
            "title": f.title,
            "severity": f.risk or "MEDIUM",
            "cost": f.cost_band or "Review",
            "effort": f.effort or "MEDIUM",
            "detail": f.rationale or "",
            "action": f.implementation or "",
            "mode": "REPORT_ONLY" if f.automatable else "MANUAL_REVIEW",
            "automatable": bool(f.automatable),
            "finding_id": f.id,
            "gain": float(f.possible_gain or 0),
        })

    seen = set()
    out = []
    for item in plan:
        k = (item.get("source"), item.get("title"))
        if k in seen:
            continue
        seen.add(k)
        out.append(item)

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    out.sort(key=lambda x: (order.get(x.get("severity"), 9), x.get("effort", ""), x.get("title", "")))
    return out
