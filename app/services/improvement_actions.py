SUPPORTED_ACTIONS = {
    "ca_require_mfa":"Require MFA",
    "ca_block_legacy":"Block legacy authentication",
    "identity_sspr":"Enable supported SSPR policy",
    "authenticator_campaign":"Enable Authenticator registration campaign",
}

def status_for(f):
    return (f.raw or {}).get("_catalogStatus") or (
        "COMPLETE" if f.max_score and f.current_score>=f.max_score
        else "PARTIAL" if f.current_score else "OUTSTANDING")

def row_for(f):
    raw=f.raw or {}; status=status_for(f)
    safe=bool(f.automatable and f.remediation_key in SUPPORTED_ACTIONS
              and status in {"OUTSTANDING","PARTIAL"})
    return {"id":f.id,"control_id":f.control_id,"title":f.title,"category":f.category,
            "service":raw.get("service") or "","current":f.current_score,"max":f.max_score,
            "gain":f.possible_gain,"status":status,"priority":f.priority,"risk":f.risk,
            "effort":f.effort,"impact":f.user_impact,
            "license":f.license_note or "Confirm tenant licensing.",
            "implementation":f.implementation,"rationale":f.rationale,
            "automatable":bool(f.automatable),"safe_automation":safe,
            "remediation_key":f.remediation_key}

def build_view(scan, findings, status="", category="", automation=""):
    all_rows=[row_for(f) for f in findings]
    rows=list(all_rows)
    if status: rows=[r for r in rows if r["status"]==status]
    if category: rows=[r for r in rows if r["category"]==category]
    if automation=="safe": rows=[r for r in rows if r["safe_automation"]]
    elif automation=="manual": rows=[r for r in rows if not r["safe_automation"]]
    rows.sort(key=lambda r:(r["status"]=="COMPLETE",r["status"]=="NOT_SCORED",
                            not r["safe_automation"],-float(r["gain"] or 0),r["title"].lower()))
    safe=[r for r in all_rows if r["safe_automation"]]
    summary={"secure_score":scan.percent,"points":scan.secure_score,"max_points":scan.max_score,
             "remaining":max(0.0,scan.max_score-scan.secure_score),"catalogue":len(all_rows),
             "scored":sum(r["status"]!="NOT_SCORED" for r in all_rows),
             "complete":sum(r["status"]=="COMPLETE" for r in all_rows),
             "partial":sum(r["status"]=="PARTIAL" for r in all_rows),
             "outstanding":sum(r["status"]=="OUTSTANDING" for r in all_rows),
             "not_scored":sum(r["status"]=="NOT_SCORED" for r in all_rows),
             "safe_count":len(safe),"safe_gain":round(sum(float(r["gain"] or 0) for r in safe),2)}
    return rows, sorted({r["category"] for r in all_rows if r["category"]}), summary
