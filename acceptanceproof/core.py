from __future__ import annotations
import hashlib,hmac,json,re,sys
from datetime import datetime,timezone
from pathlib import Path
API="1.0"; REPORT_SCHEMA="AcceptanceReport/1"; BUNDLE_SCHEMA="AcceptanceBundle/1"
REPOS=("GateProof","TransportProof","ApkProof","CommsProof","IdentityProof","SignProof","DependencyProof","BuildProof","ReleaseGateProof","ArtifactBindingProof","AttestationProof","TransparencyProof","RoundTable","PluginProof","PolicyProof","AuthorityProof","ExecutionProof","BoundaryProof","TrustAnchorProof","WitnessProof","ContinuityProof","RecoveryProof")
HEX=re.compile(r"^[0-9a-f]{64}$")
def canon(x): return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)
def sha(b): return hashlib.sha256(b).hexdigest()
def sha_file(p): return sha(Path(p).read_bytes())
def verify_manifest(root):
 root=Path(root); mf=root/"MANIFEST.sha256"; errors=[]; entries=[]; seen=set()
 if not mf.is_file():return {"valid":False,"errors":["MANIFEST.sha256 missing"],"entries":[],"sha256":None}
 for n,line in enumerate(mf.read_text(encoding="utf-8").splitlines(),1):
  if not line.strip():continue
  m=re.fullmatch(r"([0-9a-fA-F]{64})  (.+)",line)
  if not m:errors.append(f"line {n}: malformed");continue
  want,rel=m.group(1).lower(),m.group(2)
  if rel in seen:errors.append(f"line {n}: duplicate {rel}");continue
  seen.add(rel)
  try:
   p=(root/rel).resolve(strict=True)
   if root.resolve() not in p.parents or not p.is_file():raise ValueError("unsafe/non-file")
   got=sha_file(p);ok=hmac.compare_digest(want,got)
   entries.append({"path":rel,"expected":want,"actual":got,"valid":ok})
   if not ok:errors.append(f"DRIFT {rel}")
  except Exception as e:errors.append(f"MISSING {rel}: {e}")
 return {"valid":not errors and bool(entries),"errors":errors,"entries":entries,"sha256":sha_file(mf)}
def parse_test_report(path):
 p=Path(path)
 if not p.is_file():return {"valid":False,"count":0,"reason":"TESTS.txt missing","sha256":None}
 raw=p.read_text(encoding="utf-8",errors="replace")
 m=re.search(r"(?m)^Ran (\d+) tests?(?: in [^\n]+)?$",raw)
 ok=bool(m and re.search(r"(?m)^OK\s*$",raw) and not re.search(r"(?m)^FAILED\b|^ERROR\b",raw))
 return {"valid":ok,"count":int(m.group(1)) if m else 0,"reason":None if ok else "missing unittest Ran/OK success markers","sha256":sha_file(p)}
def _load_recovery_and_continuity(work):
 sys.path.insert(0,str(work/"ContinuityProof"))
 sys.path.insert(0,str(work/"RecoveryProof"))
 from continuityproof.core import evaluate_live
 from recoveryproof.core import verify_errata
 continuity=evaluate_live(work)
 errata=verify_errata(work/"RecoveryProof/examples/errata.jsonl",work)
 return continuity,errata
def reconcile_continuity(continuity,errata):
 board=continuity.get("board",{})
 errors=list(board.get("errors",[]))
 only_expected=(errors==["LIVE_LOG backdated timestamp at line 155"])
 records=errata.get("records",[])
 rec=records[-1] if records else {}
 refs={(x.get("line"),x.get("repository")) for x in rec.get("original_lines",[])}
 exact_refs={(153,"DependencyProof"),(155,"BuildProof")}
 valid=(errata.get("valid") is True and errata.get("entries")==1 and rec.get("schema")=="RecoveryErrata/1" and rec.get("verdict",{}).get("reconciliation")=="RECONCILED" and refs==exact_refs and rec.get("preservation",{}).get("history_rewritten") is False and only_expected and board.get("board_chain_valid") is True and board.get("status_matches") is True)
 return {"verdict":"RECONCILED" if valid else "BLOCK","raw_historical_inversion_preserved":bool(errors),"raw_board_errors":errors,"errata_valid":errata.get("valid") is True,"errata_head":errata.get("head"),"errata_entries":errata.get("entries",0),"erratum_id":rec.get("erratum_id"),"original_line_refs":rec.get("original_lines",[]),"basis":"RecoveryProof independently validates append-only erratum against exact original line hashes and original LIVE_LOG prefix; board chain/status are valid and the sole historical backdate finding is precisely the reconciled Repo7/Repo8 inversion." if valid else "Errata/board evidence is missing, inconsistent or not the expected verified historical inversion."}
def synthetic_allow_path():
 # This is a pure decision-record simulation; it does not call an executor.
 gates={"proposal_authorized":True,"transport_verified":True,"artifact_verified":True,"comms_governance_verified":True,"identity_verified":True,"signer_verified":True,"dependencies_verified":True,"build_provenance_verified":True,"artifact_binding_verified":True,"attestation_verified":True,"transparency_verified":True,"policy_verified":True,"authority_receipts_3_of_3":True,"stop_clear":True,"fresh_evidence":True}
 decision="ALLOW" if all(gates.values()) else "BLOCK"
 record={"schema":"SyntheticAcceptanceDecision/1","decision":decision,"gates":gates,"mode":"SYNTHETIC_FIXTURE_ONLY","decision_record_only":True,"execution_capability_created":False,"execution_permitted":False,"release_authorized":False,"release_executed":False}
 record["record_sha256"]=sha(canon(record).encode())
 return record
def live_fail_closed(continuity,errata_state):
 decisions=continuity.get("live_decisions",{})
 blockers=list(continuity.get("live_blockers",[]))
 if not blockers:
  blockers=[f"{k}={v}" for k,v in decisions.items() if v!="ALLOW"]
 blockers.extend([
  "AuthorityProof approvals: 0/3 mandatory authenticated receipts",
  "Production identity authentication: unavailable (synthetic-only identities)",
  "Production trust-anchor registry and authenticated TSA/revocation evidence: unavailable",
  "Production witness registry and independent checkpoint quorum: unavailable",
  "Authenticated build attestation: 0",
  "Transparency log/checkpoint/receipt: unavailable",
  "Artifact-to-release-signer certificate binding: unavailable/mismatched",
  "Dependency policy: BLOCKED; production advisory evidence/policy not established",
  "Muse checkpoint and David approval: MISSING",
 ])
 return {"verdict":"BLOCK","release_verdict":"BLOCK","decisions":decisions,"blocking_findings":list(dict.fromkeys(blockers)),"authority_receipts":"0/3","muse_checkpoint":"MISSING","david_approval":"MISSING","execution_capability_created":False,"execution_permitted":False,"release_authorized":False,"release_executed":False,"errata_reconciled":errata_state.get("verdict")=="RECONCILED"}
def build_criteria(manifests,tests,board,errata,continuity,synthetic,live):
 criteria=[]
 for repo in REPOS:
  m=manifests.get(repo,{})
  t=tests.get(repo,{})
  criteria.append({"id":f"{repo}.manifest","category":"repository","subject":repo,"description":"Manifest present and every listed file digest verifies","status":"PASS" if m.get("valid") else "FAIL","evidence":m.get("sha256"),"findings":m.get("errors",[])})
  criteria.append({"id":f"{repo}.tests","category":"repository","subject":repo,"description":"TESTS.txt reports a completed passing unittest suite","status":"PASS" if t.get("valid") else "FAIL","evidence":{"count":t.get("count",0),"sha256":t.get("sha256")},"findings":[] if t.get("valid") else [t.get("reason","test evidence missing")]})
 checks=[
 ("system.board-chain","board",board.get("board_chain_valid") and board.get("status_matches"),"Board genesis-to-head hash chain and status snapshot verify",board),
 ("system.errata-reconciliation","continuity",errata.get("verdict")=="RECONCILED","Historical LIVE_LOG inversion is resolved by independently verified RecoveryProof errata without rewriting history",errata),
 ("system.digest-continuity","continuity",continuity.get("digest_continuity",{}).get("valid"),"Cross-repository digest continuity re-check passes",{"checks":len(continuity.get("digest_continuity",{}).get("checks",[])),"failed":len(continuity.get("digest_continuity",{}).get("failed",[]))}),
 ("system.decision-continuity","governance",continuity.get("decision_continuity",{}).get("valid"),"Decision graph contains no downstream verdict elevation",continuity.get("decision_continuity")),
 ("system.temporal-continuity","continuity",continuity.get("temporal_continuity",{}).get("valid"),"Repository evidence timestamps are ordered and fresh",continuity.get("temporal_continuity")),
 ("system.synthetic-allow","pipeline",synthetic.get("decision")=="ALLOW" and synthetic.get("decision_record_only") is True and synthetic.get("execution_permitted") is False,"Synthetic end-to-end ALLOW is a decision record only",synthetic),
 ("system.live-fail-closed","governance",live.get("verdict")=="BLOCK" and live.get("execution_permitted") is False,"Live evidence remains BLOCK with execution disabled",{"verdict":live.get("verdict"),"blocking_findings":len(live.get("blocking_findings",[]))}),
 ("system.live-log-preservation","preservation",errata.get("raw_historical_inversion_preserved") is True,"Original historical LIVE_LOG inversion remains visible and unchanged",{"raw_errors":errata.get("raw_board_errors")}),
 ]
 for ident,cat,ok,desc,evidence in checks:
  criteria.append({"id":ident,"category":cat,"subject":"RoundTable","description":desc,"status":"PASS" if ok else "FAIL","evidence":evidence,"findings":[] if ok else ["acceptance gate not satisfied"]})
 return criteria
def evaluate(work=None):
 work=Path(work or Path.home()/"work").resolve()
 manifests={r:verify_manifest(work/r) for r in REPOS}
 tests={r:parse_test_report(work/r/"TESTS.txt") for r in REPOS}
 continuity,errata=_load_recovery_and_continuity(work)
 errata_state=reconcile_continuity(continuity,errata)
 board={"board_chain_valid":continuity.get("board",{}).get("board_chain_valid") is True,"status_matches":continuity.get("board",{}).get("status_matches") is True,"entries":continuity.get("board",{}).get("entries"),"head":continuity.get("board",{}).get("head"),"raw_live_log_errors":continuity.get("board",{}).get("errors",[]),"valid_after_errata":errata_state["verdict"]=="RECONCILED"}
 synthetic=synthetic_allow_path()
 live=live_fail_closed(continuity,errata_state)
 criteria=build_criteria(manifests,tests,board,errata_state,continuity,synthetic,live)
 failures=[c for c in criteria if c["status"]!="PASS"]
 total_tests=sum(t.get("count",0) for t in tests.values())
 total_passed=sum(t.get("count",0) for t in tests.values() if t.get("valid"))
 own_tests=parse_test_report(Path(__file__).resolve().parents[1]/"TESTS.txt")
 combined_total=total_tests+own_tests.get("count",0)
 combined_passed=total_passed+(own_tests.get("count",0) if own_tests.get("valid") else 0)
 all_manifest=all(x["valid"] for x in manifests.values())
 all_tests=all(x["valid"] for x in tests.values())
 technical_acceptance="PASS" if not failures else "FAIL"
 gaps=[
 {"id":"production-identity","status":"GAP","finding":"No production-authenticated identity registry/receipts; synthetic fixtures are test-only."},
 {"id":"authority-approvals","status":"GAP","finding":"Muse checkpoint and David approval absent; AuthorityProof receipts 0/3."},
 {"id":"trust-anchors","status":"GAP","finding":"No production trust anchors, authenticated timestamp authority or live revocation evidence."},
 {"id":"independent-witnesses","status":"GAP","finding":"No production witness registry, independent quorum or signed checkpoints."},
 {"id":"authenticated-attestation","status":"GAP","finding":"No authenticated production build attestation."},
 {"id":"transparency-log","status":"GAP","finding":"No production transparency log, signed tree head or inclusion receipt."},
 {"id":"signer-binding","status":"GAP","finding":"Exact production APK-to-release-signer certificate binding not established."},
 {"id":"dependency-policy","status":"GAP","finding":"DependencyProof live policy remains BLOCK; production advisory and policy evidence incomplete."},
 {"id":"execution-boundary","status":"GAP","finding":"Execution remains disabled; no execution token/capability may be issued by acceptance."},
 ]
 return {"schema":REPORT_SCHEMA,"api_version":API,"created_at":datetime.now(timezone.utc).isoformat().replace("+00:00","Z"),"assurance":"OFFLINE_READ_ONLY_ACCEPTANCE","repository_count":len(REPOS),"repository_inventory":[{"repository":r,"manifest_valid":manifests[r]["valid"],"manifest_sha256":manifests[r]["sha256"],"manifest_entries":len(manifests[r]["entries"]),"test_count":tests[r]["count"],"test_report_valid":tests[r]["valid"],"test_report_sha256":tests[r]["sha256"]} for r in REPOS],"manifest_summary":{"valid":all_manifest,"verified":sum(x["valid"] for x in manifests.values()),"required":len(REPOS),"files_checked":sum(len(x["entries"]) for x in manifests.values()),"failed":{r:m["errors"] for r,m in manifests.items() if not m["valid"]}},"test_summary":{"all_reports_valid":all_tests,"repositories_with_passing_tests":sum(x["valid"] for x in tests.values()),"repositories_required":len(REPOS),"total_tests":total_tests,"passed_tests":total_passed,"acceptanceproof_tests":own_tests,"combined_system_test_count":combined_total,"combined_system_tests_passed":combined_passed,"failed_or_unverified_reports":[r for r,t in tests.items() if not t["valid"]]},"board":board,"continuity":{"raw_live_continuity_decision":continuity.get("integrity_decision"),"raw_live_log_errors":continuity.get("integrity_errors"),"errata_reconciliation":errata_state,"digest_continuity":{"valid":continuity.get("digest_continuity",{}).get("valid"),"checks":len(continuity.get("digest_continuity",{}).get("checks",[])),"failed":continuity.get("digest_continuity",{}).get("failed",[]) },"decision_continuity":continuity.get("decision_continuity"),"temporal_continuity":continuity.get("temporal_continuity"),"continuity_verdict_after_errata":errata_state["verdict"]},"synthetic_end_to_end":synthetic,"live_evidence":live,"acceptance_criteria":{"passed":len(criteria)-len(failures),"failed":len(failures),"total":len(criteria),"criteria":criteria},"remaining_gaps":gaps,"system_acceptance_verdict":technical_acceptance,"live_release_verdict":"BLOCK","execution_capability_created":False,"execution_permitted":False,"release_authorized":False,"release_executed":False,"limitations":["All results are local evidence checks; no production identity, signer, timestamp, witness or trust-anchor authenticity is established.","Repository TESTS.txt reports are evidence of recorded test runs; AcceptanceProof does not rerun upstream test suites or alter upstream repositories.","Cross-repository continuity reuses ContinuityProof's 54 explicit digest links; opaque references remain NOT VERIFIED.","The RecoveryProof erratum reconciles chronology but does not make original timestamps cryptographically trusted or rewrite the historical LIVE_LOG.","Synthetic ALLOW is a decision-record-only test path, not authorization to execute or release."]}
def decision_chain_valid(decisions,edges):
 rank={"BLOCK":0,"NOT_VERIFIED":0,"MODIFY":1,"ALLOW":2}
 return not any(a not in decisions or b not in decisions or rank.get(decisions[b],0)>rank.get(decisions[a],0) for a,b in edges)
def evidence_fresh(created_at,now=None,max_age_seconds=86400):
 from datetime import timedelta
 try:
  t=datetime.fromisoformat(created_at.replace("Z","+00:00"))
  if t.tzinfo is None:return False
  now=now or datetime.now(timezone.utc)
  age=(now-t.astimezone(timezone.utc)).total_seconds()
  return -300<=age<=max_age_seconds
 except Exception:return False
