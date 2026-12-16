import argparse,json,sys
from pathlib import Path
from .core import *
from .audit import Audit
ROOT=Path(__file__).resolve().parents[1]
WORK=Path.home()/"work"
def bundle_for(report,audit):
 b={"schema":BUNDLE_SCHEMA,"version":1,"created_at":report["created_at"],"system_acceptance_verdict":report["system_acceptance_verdict"],"live_release_verdict":report["live_release_verdict"],"repository_count":report["repository_count"],"manifest_summary":report["manifest_summary"],"test_summary":report["test_summary"],"board":report["board"],"continuity":report["continuity"],"acceptance_criteria":report["acceptance_criteria"],"remaining_gaps":report["remaining_gaps"],"synthetic_end_to_end":report["synthetic_end_to_end"],"live_evidence":report["live_evidence"],"audit":{"valid":audit["valid"],"entries":audit["entries"],"head":audit["head"]},"execution_capability_created":False,"execution_permitted":False,"release_authorized":False,"release_executed":False,"read_only":True}
 b["report_sha256"]=sha(canon(report).encode());b["bundle_sha256"]=sha(canon(b).encode())
 return b
def verify_bundle(b):
 body={k:v for k,v in b.items() if k!="bundle_sha256"}
 valid=(b.get("schema")==BUNDLE_SCHEMA and hmac.compare_digest(sha(canon(body).encode()),str(b.get("bundle_sha256",""))) and b.get("system_acceptance_verdict")=="PASS" and b.get("live_release_verdict")=="BLOCK" and b.get("execution_permitted") is False and b.get("release_authorized") is False)
 return {"valid":valid,"system_acceptance_verdict":b.get("system_acceptance_verdict"),"live_release_verdict":b.get("live_release_verdict"),"repositories":b.get("repository_count"),"tests":b.get("test_summary",{}).get("combined_system_test_count",b.get("test_summary",{}).get("total_tests")),"audit":b.get("audit")}
def main():
 p=argparse.ArgumentParser(prog="acceptanceproof",description="Offline end-to-end Round Table system acceptance.")
 s=p.add_subparsers(dest="cmd",required=True)
 s.add_parser("evaluate-live")
 s.add_parser("verify-audit")
 s.add_parser("verify-bundle")
 s.add_parser("verify-report")
 a=p.parse_args()
 try:
  if a.cmd=="verify-audit":print(json.dumps(Audit(ROOT/"examples/acceptance-audit.jsonl").verify(),indent=2));return 0
  if a.cmd=="verify-bundle":
   b=json.loads((ROOT/"examples/offline-acceptance-bundle.json").read_text());v=verify_bundle(b);print(json.dumps(v,indent=2));return 0 if v["valid"] else 2
  if a.cmd=="verify-report":
   r=json.loads((ROOT/"examples/live-acceptance-report.json").read_text())
   b=json.loads((ROOT/"examples/offline-acceptance-bundle.json").read_text())
   ok=hmac.compare_digest(b.get("report_sha256",""),sha(canon(r).encode())) and r.get("system_acceptance_verdict")==b.get("system_acceptance_verdict")
   print(json.dumps({"valid":ok,"system_acceptance_verdict":r.get("system_acceptance_verdict"),"live_release_verdict":r.get("live_release_verdict"),"criteria":r.get("acceptance_criteria",{}).get("total")},indent=2));return 0 if ok else 2
  report=evaluate(WORK)
  (ROOT/"examples/live-acceptance-report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
  audit=Audit(ROOT/"examples/acceptance-audit.jsonl")
  receipt=audit.append({"event":"end-to-end-system-acceptance","created_at":report["created_at"],"system_acceptance_verdict":report["system_acceptance_verdict"],"live_release_verdict":report["live_release_verdict"],"repository_count":report["repository_count"],"manifest_summary":report["manifest_summary"],"test_summary":report["test_summary"],"continuity_verdict_after_errata":report["continuity"]["continuity_verdict_after_errata"],"criteria":report["acceptance_criteria"],"execution_permitted":False,"release_authorized":False})
  state=audit.verify(); bundle=bundle_for(report,state)
  (ROOT/"examples/offline-acceptance-bundle.json").write_text(json.dumps(bundle,indent=2,sort_keys=True)+"\n")
  print(json.dumps({"system_acceptance_verdict":report["system_acceptance_verdict"],"live_release_verdict":report["live_release_verdict"],"repositories":report["repository_count"],"manifests":report["manifest_summary"],"tests":report["test_summary"],"board":report["board"],"continuity":report["continuity"],"criteria":report["acceptance_criteria"]["passed"],"criteria_total":report["acceptance_criteria"]["total"],"failed_criteria":report["acceptance_criteria"]["failed"],"blocking_findings":report["live_evidence"]["blocking_findings"],"remaining_gaps":report["remaining_gaps"],"audit":receipt,"bundle_sha256":bundle["bundle_sha256"],"execution_permitted":False,"release_authorized":False},indent=2))
  return 0 if report["system_acceptance_verdict"]=="PASS" else 2
 except Exception as e:
  print(json.dumps({"system_acceptance_verdict":"FAIL","error":type(e).__name__,"message":str(e)}));return 2
if __name__=="__main__":raise SystemExit(main())
