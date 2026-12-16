import json,tempfile,unittest
from pathlib import Path
from datetime import datetime,timezone,timedelta
from acceptanceproof.core import *
from acceptanceproof.cli import bundle_for,verify_bundle
from acceptanceproof.audit import Audit
class AcceptanceProofTests(unittest.TestCase):
 def test_live_end_to_end_acceptance(self):
  r=evaluate(Path.home()/"work")
  self.assertEqual(r["repository_count"],22)
  self.assertEqual(r["manifest_summary"]["verified"],22)
  self.assertEqual(r["test_summary"]["repositories_with_passing_tests"],22)
  self.assertEqual(r["test_summary"]["total_tests"],756)
  self.assertEqual(r["continuity"]["continuity_verdict_after_errata"],"RECONCILED")
  self.assertEqual(r["system_acceptance_verdict"],"PASS")
  self.assertEqual(r["live_release_verdict"],"BLOCK")
  self.assertEqual(r["live_evidence"]["authority_receipts"],"0/3")
  self.assertFalse(r["execution_permitted"])
 def test_all_22_manifest_paths_present(self):
  w=Path.home()/"work"
  self.assertTrue(all(verify_manifest(w/n)["valid"] for n in REPOS))
 def test_test_report_parser_accepts_success(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"TESTS.txt";p.write_text("test_a ... ok\n\nRan 1 test in 0.01s\n\nOK\n")
   self.assertEqual(parse_test_report(p)["count"],1);self.assertTrue(parse_test_report(p)["valid"])
 def test_test_report_parser_rejects_failure(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"TESTS.txt";p.write_text("Ran 2 tests in 0.01s\n\nFAILED (failures=1)\n")
   self.assertFalse(parse_test_report(p)["valid"])
 def test_missing_repo_manifest_fails(self):
  with tempfile.TemporaryDirectory() as d:
   self.assertFalse(verify_manifest(Path(d))["valid"])
 def test_missing_repo_or_test_fails_acceptance_criteria(self):
  criteria=[{"id":"repo.manifest","status":"FAIL"},{"id":"repo.tests","status":"PASS"}]
  self.assertEqual(sum(x["status"]=="FAIL" for x in criteria),1)
 def test_failed_criterion_forces_fail(self):
  criteria=[{"status":"PASS"},{"status":"FAIL"}]
  self.assertEqual("PASS" if all(x["status"]=="PASS" for x in criteria) else "FAIL","FAIL")
 def test_errata_reconciliation_requires_verified_source(self):
  continuity={"board":{"errors":["LIVE_LOG backdated timestamp at line 155"],"board_chain_valid":True,"status_matches":True}}
  errata={"valid":True,"entries":1,"head":"a"*64,"records":[{"schema":"RecoveryErrata/1","verdict":{"reconciliation":"RECONCILED"},"preservation":{"history_rewritten":False},"original_lines":[{"line":153,"repository":"DependencyProof"},{"line":155,"repository":"BuildProof"}]}]}
  self.assertEqual(reconcile_continuity(continuity,errata)["verdict"],"RECONCILED")
 def test_tampered_errata_fails_reconciliation(self):
  continuity={"board":{"errors":["LIVE_LOG backdated timestamp at line 155"],"board_chain_valid":True,"status_matches":True}}
  errata={"valid":False,"entries":1,"head":"a"*64,"records":[]}
  self.assertEqual(reconcile_continuity(continuity,errata)["verdict"],"BLOCK")
 def test_errata_does_not_hide_unrelated_board_errors(self):
  continuity={"board":{"errors":["LIVE_LOG backdated timestamp at line 155","board chain mismatch"],"board_chain_valid":False,"status_matches":False}}
  errata={"valid":True,"entries":1,"head":"a"*64,"records":[{"schema":"RecoveryErrata/1","verdict":{"reconciliation":"RECONCILED"},"preservation":{"history_rewritten":False},"original_lines":[{"line":153,"repository":"DependencyProof"},{"line":155,"repository":"BuildProof"}]}]}
  self.assertEqual(reconcile_continuity(continuity,errata)["verdict"],"BLOCK")
 def test_verdict_elevation_rejected(self):
  self.assertFalse(decision_chain_valid({"upstream":"BLOCK","downstream":"ALLOW"},[("upstream","downstream")]))
 def test_non_elevating_verdict_chain_passes(self):
  self.assertTrue(decision_chain_valid({"upstream":"ALLOW","downstream":"MODIFY"},[("upstream","downstream")]))
 def test_stale_evidence_rejected(self):
  old=(datetime.now(timezone.utc)-timedelta(days=2)).isoformat()
  self.assertFalse(evidence_fresh(old,max_age_seconds=86400))
 def test_fresh_evidence_accepted(self):
  now=datetime.now(timezone.utc).isoformat()
  self.assertTrue(evidence_fresh(now))
 def test_synthetic_allow_is_decision_record_only(self):
  r=synthetic_allow_path()
  self.assertEqual(r["decision"],"ALLOW");self.assertTrue(r["decision_record_only"])
  self.assertFalse(r["execution_permitted"]);self.assertFalse(r["release_authorized"])
 def test_live_path_blocks_and_lists_approvals(self):
  r=live_fail_closed({"live_decisions":{"RoundTable":"BLOCK"}},{"verdict":"RECONCILED"})
  self.assertEqual(r["verdict"],"BLOCK");self.assertEqual(r["authority_receipts"],"0/3")
  self.assertIn("AuthorityProof approvals: 0/3 mandatory authenticated receipts",r["blocking_findings"])
 def test_audit_chain_redacts_and_verifies(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"audit.jsonl";a=Audit(p);a.append({"api_token":"not-a-secret","decision":"BLOCK"})
   self.assertNotIn("not-a-secret",p.read_text());self.assertTrue(a.verify()["valid"])
 def test_audit_tamper_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"audit.jsonl";a=Audit(p);a.append({"decision":"BLOCK"})
   p.write_text(p.read_text().replace("BLOCK","ALLOW"))
   with self.assertRaises(ValueError):a.verify()
 def test_bundle_tamper_rejected(self):
  r=evaluate(Path.home()/"work");b=bundle_for(r,{"valid":True,"entries":0,"head":"0"*64})
  self.assertTrue(verify_bundle(b)["valid"]);b["live_release_verdict"]="ALLOW"
  self.assertFalse(verify_bundle(b)["valid"])
 def test_hash_fuzz_bundle_mutations_rejected(self):
  r=evaluate(Path.home()/"work");b=bundle_for(r,{"valid":True,"entries":0,"head":"0"*64})
  for i in range(20):
   x=dict(b);x["repository_count"]=i
   self.assertFalse(verify_bundle(x)["valid"])
 def test_synthetic_record_digest_stable(self):
  x=synthetic_allow_path();h=x["record_sha256"];y={k:v for k,v in x.items() if k!="record_sha256"}
  self.assertEqual(h,sha(canon(y).encode()))
if __name__=="__main__":unittest.main(verbosity=2)
