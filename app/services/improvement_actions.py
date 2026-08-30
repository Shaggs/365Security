
from app.services.remediation_engine import plan_for_finding

def status_for(f):
    return (f.raw or {}).get("_catalogStatus") or ("COMPLETE" if f.max_score and f.current_score>=f.max_score else "PARTIAL" if f.current_score else "OUTSTANDING")

def row_for(f):
    p=plan_for_finding(f); raw=f.raw or {}
    p.update({"id":f.id,"service":raw.get("service") or "","current":float(f.current_score or 0),"max":float(f.max_score or 0),
              "priority":f.priority,"risk":f.risk,"effort":f.effort,"impact":f.user_impact,"rationale":f.rationale,
              "automatable":p["mode"] in {"AUTO","CONFIRM","CONFIGURE"},
              "safe_automation":p["mode"]=="AUTO" and bool(p.get("safe_for_fix_all")),
              "remediation_key":p.get("handler") or ""})
    return p

def build_view(scan,findings,status="",category="",automation=""):
    all_rows=[row_for(f) for f in findings]; rows=list(all_rows)
    if status: rows=[r for r in rows if r["status"]==status]
    if category: rows=[r for r in rows if r["category"]==category]
    if automation=="safe": rows=[r for r in rows if r["safe_automation"]]
    elif automation=="confirm": rows=[r for r in rows if r["mode"]=="CONFIRM"]
    elif automation=="guided": rows=[r for r in rows if r["mode"] in {"GUIDED","CONFIGURE"}]
    rank={"AUTO":0,"CONFIRM":1,"CONFIGURE":2,"GUIDED":3,"MANUAL":4,"COMPLETE":5}
    rows.sort(key=lambda r:(r["status"]=="COMPLETE",r["status"]=="NOT_SCORED",rank.get(r["mode"],9),-float(r["gain"] or 0),r["title"].lower()))
    safe=[r for r in all_rows if r["safe_automation"] and r["status"] in {"OUTSTANDING","PARTIAL"}]
    confirm=[r for r in all_rows if r["mode"]=="CONFIRM" and r["status"] in {"OUTSTANDING","PARTIAL"}]
    guided=[r for r in all_rows if r["mode"] in {"GUIDED","CONFIGURE"} and r["status"]!="COMPLETE"]
    projected=min(float(scan.max_score or 0),float(scan.secure_score or 0)+sum(float(r["gain"] or 0) for r in safe))
    summary={"secure_score":scan.percent,"points":scan.secure_score,"max_points":scan.max_score,"remaining":max(0.0,scan.max_score-scan.secure_score),
             "catalogue":len(all_rows),"scored":sum(r["status"]!="NOT_SCORED" for r in all_rows),
             "complete":sum(r["status"]=="COMPLETE" for r in all_rows),"partial":sum(r["status"]=="PARTIAL" for r in all_rows),
             "outstanding":sum(r["status"]=="OUTSTANDING" for r in all_rows),"not_scored":sum(r["status"]=="NOT_SCORED" for r in all_rows),
             "safe_count":len(safe),"safe_gain":round(sum(float(r["gain"] or 0) for r in safe),2),"confirm_count":len(confirm),
             "guided_count":len(guided),"projected_score":round(projected,2),
             "projected_percent":round(projected/scan.max_score*100,1) if scan.max_score else 0.0}
    return rows,sorted({r["category"] for r in all_rows if r["category"]}),summary
