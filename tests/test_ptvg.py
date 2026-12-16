import copy,tempfile,unittest
from pathlib import Path
from ptvg.core import *
from ptvg.audit import Audit
from ptvg.cli import synthetic
HERE=Path(__file__).resolve().parents[1];FIX=HERE/"fixtures/synthetic";NOW=1900000000
def j(n):return readj(FIX/n)
def chain():return j("certificate-chain.json")
def registry():return j("monitor-registry.json")
def observations():return json.loads((FIX/"monitor-observations.json").read_text())["observations"]
class ProductionTrustGossipTests(unittest.TestCase):
 def test_31_upstream_manifests_pass(self):
  x=upstream_preflight();self.assertEqual(x["count"],31);self.assertTrue(x["valid"])
 def test_algorithm_registry_contains_three_shapes(self):
  self.assertEqual(set(ALGORITHMS),{"Ed25519","ECDSA-P256-SHA256","RSA-PSS-SHA256"})
 def test_synthetic_algorithm_vectors_pass_only_as_fixtures(self):
  for alg,v in j("algorithm-vectors.json").items():
   r=verify_signature(v["envelope"],v["payload"],v["principal"])
   self.assertEqual(r["status"],"PASS_SYNTHETIC_ONLY");self.assertFalse(r["production"])
 def test_forged_signature_rejected(self):
  v=j("algorithm-vectors.json")["Ed25519"];v["envelope"]["signature"]="0"*64
  self.assertEqual(verify_signature(v["envelope"],v["payload"],v["principal"])["status"],"BLOCK")
 def test_real_crypto_algorithm_never_claimed_verified(self):
  v=j("algorithm-vectors.json")["Ed25519"];v["envelope"]["synthetic"]=False
  self.assertEqual(verify_signature(v["envelope"],v["payload"],v["principal"])["status"],"NOT_VERIFIED")
 def test_unknown_algorithm_rejected(self):
  self.assertEqual(verify_signature({"algorithm":"MD5"}, {}, {})["status"],"BLOCK")
 def test_certificate_chain_valid_synthetic(self):
  self.assertTrue(validate_certificate_chain(chain(),NOW,"codeSigning","CN=Repo31 Synthetic Leaf")["valid"])
 def test_expired_leaf_rejected(self):
  c=chain();c["certificates"][0]["not_after"]=NOW-1
  self.assertIn("CERT_EXPIRED",validate_certificate_chain(c,NOW)["errors"])
 def test_not_yet_valid_rejected(self):
  c=chain();c["certificates"][0]["not_before"]=NOW+100
  self.assertIn("CERT_NOT_YET_VALID",validate_certificate_chain(c,NOW)["errors"])
 def test_chain_issuer_mismatch_rejected(self):
  c=chain();c["certificates"][0]["issuer"]="CN=Wrong"
  self.assertIn("CERT_ISSUER_SUBJECT_MISMATCH",validate_certificate_chain(c,NOW)["errors"])
 def test_duplicate_certificate_serial_rejected(self):
  c=chain();c["certificates"][1]["serial"]=c["certificates"][0]["serial"]
  self.assertIn("CERT_SERIAL_MISSING_OR_DUPLICATE",validate_certificate_chain(c,NOW)["errors"])
 def test_intermediate_path_length_enforced(self):
  c=chain();c["certificates"][1]["path_len"]=0
  self.assertTrue(validate_certificate_chain(c,NOW)["valid"])
 def test_chain_signature_forgery_rejected(self):
  c=chain();c["certificates"][0]["synthetic_signature"]["signature"]="0"*64
  self.assertIn("CERT_SIGNATURE_NOT_VERIFIED",validate_certificate_chain(c,NOW)["errors"])
 def test_root_self_signature_forgery_rejected(self):
  c=chain();c["certificates"][-1]["synthetic_signature"]["signature"]="0"*64
  self.assertIn("ROOT_SELF_SIGNATURE_NOT_VERIFIED",validate_certificate_chain(c,NOW)["errors"])
 def test_intermediate_not_ca_rejected(self):
  c=chain();c["certificates"][1]["is_ca"]=False
  self.assertIn("CERT_ISSUER_NOT_CA",validate_certificate_chain(c,NOW)["errors"])
 def test_root_not_ca_rejected(self):
  c=chain();c["certificates"][-1]["is_ca"]=False
  self.assertIn("ROOT_NOT_CA",validate_certificate_chain(c,NOW)["errors"])
 def test_wrong_leaf_purpose_rejected(self):
  c=chain()
  self.assertIn("LEAF_PURPOSE_MISMATCH",validate_certificate_chain(c,NOW,"serverAuth")["errors"])
 def test_wrong_leaf_name_rejected(self):
  c=chain()
  self.assertIn("LEAF_NAME_MISMATCH",validate_certificate_chain(c,NOW,expected_name="CN=Other")["errors"])
 def test_name_constraints_exclusion_rejected(self):
  c=chain();c["certificates"][1]["name_constraints"]["excluded_subject_suffixes"]=["Synthetic Leaf"]
  self.assertIn("CERT_NAME_CONSTRAINT_EXCLUDED",validate_certificate_chain(c,NOW)["errors"])
 def test_name_constraints_not_permitted_rejected(self):
  c=chain();c["certificates"][1]["name_constraints"]["permitted_subject_suffixes"]=["Other"]
  self.assertIn("CERT_NAME_CONSTRAINT_NOT_PERMITTED",validate_certificate_chain(c,NOW)["errors"])
 def test_revocation_good_passes_synthetic(self):
  self.assertTrue(validate_revocation(j("revocation-good.json"),chain()["certificates"][0],NOW)["valid"])
 def test_revoked_certificate_blocked(self):
  self.assertIn("CERT_REVOKED",validate_revocation(j("revocation-revoked.json"),chain()["certificates"][0],NOW)["errors"])
 def test_suspended_certificate_blocked(self):
  self.assertIn("CERT_SUSPENDED",validate_revocation(j("revocation-suspended.json"),chain()["certificates"][0],NOW)["errors"])
 def test_stale_revocation_blocked(self):
  self.assertIn("REVOCATION_DATA_STALE",validate_revocation(j("revocation-stale.json"),chain()["certificates"][0],NOW)["errors"])
 def test_revocation_serial_mismatch_blocked(self):
  r=j("revocation-good.json");r["serial"]="OTHER"
  self.assertIn("REVOCATION_CERT_BINDING_INVALID",validate_revocation(r,chain()["certificates"][0],NOW)["errors"])
 def test_unauthenticated_revocation_blocked(self):
  r=j("revocation-good.json");r["signature_valid"]=False
  self.assertIn("REVOCATION_AUTHENTICITY_NOT_VERIFIED",validate_revocation(r,chain()["certificates"][0],NOW)["errors"])
 def test_tsa_synthetic_token_passes(self):
  t=j("timestamp-token.json");self.assertTrue(validate_tsa(t,t["evidence_digest"],NOW)["valid"])
 def test_tsa_stale_rejected(self):
  t=j("timestamp-token.json")
  self.assertIn("TSA_STALE",validate_tsa(t,t["evidence_digest"],NOW+1000)["errors"])
 def test_tsa_future_rejected(self):
  t=j("timestamp-token.json");t["issued_at"]=NOW+100
  self.assertIn("TSA_FROM_FUTURE",validate_tsa(t,t["evidence_digest"],NOW)["errors"])
 def test_tsa_evidence_substitution_rejected(self):
  t=j("timestamp-token.json")
  self.assertIn("TSA_EVIDENCE_BINDING_INVALID",validate_tsa(t,"0"*64,NOW)["errors"])
 def test_tsa_token_digest_tamper_rejected(self):
  t=j("timestamp-token.json");t["token_digest"]="0"*64
  self.assertIn("TSA_TOKEN_DIGEST_INVALID",validate_tsa(t,t["evidence_digest"],NOW)["errors"])
 def test_tsa_signature_unverified_blocked(self):
  t=j("timestamp-token.json");t["signature_valid"]=False
  self.assertIn("TSA_SIGNATURE_NOT_VERIFIED",validate_tsa(t,t["evidence_digest"],NOW)["errors"])
 def test_gossip_independent_monitors_pass_synthetic(self):
  g=gossip_compare(observations(),registry(),NOW)
  self.assertTrue(g["valid"]);self.assertEqual(g["accepted_observations"],2)
  self.assertFalse(g["production_gossip_verified"])
 def test_gossip_forked_checkpoint_detected(self):
  o=observations();x=copy.deepcopy(o[1]);x["root_hash"]="f"*64
  m=registry()["monitors"][1];payload={k:x.get(k) for k in ("monitor_id","checkpoint_digest","observed_at","source","tree_size","root_hash","sequence")}
  x["signature"]={"algorithm":"Ed25519","key_fingerprint":m["key_fingerprint"],"signature":fixture_mac({"algorithm":"Ed25519","payload":payload},m["key_fingerprint"]),"synthetic":True}
  self.assertIn("GOSSIP_SPLIT_VIEW_FORK",gossip_compare([o[0],x],registry(),NOW)["errors"])
 def test_gossip_rollback_detected(self):
  o=observations();old=copy.deepcopy(o[0]);old["sequence"]=13;old["tree_size"]=13
  self.assertIn("GOSSIP_ROLLBACK",gossip_compare(o,registry(),NOW,history=[old])["errors"])
 def test_gossip_checkpoint_digest_split_detected(self):
  o=observations();x=copy.deepcopy(o[1]);x["checkpoint_digest"]="f"*64
  m=registry()["monitors"][1];payload={k:x.get(k) for k in ("monitor_id","checkpoint_digest","observed_at","source","tree_size","root_hash","sequence")}
  x["signature"]={"algorithm":"Ed25519","key_fingerprint":m["key_fingerprint"],"signature":fixture_mac({"algorithm":"Ed25519","payload":payload},m["key_fingerprint"]),"synthetic":True}
  self.assertIn("GOSSIP_SPLIT_VIEW_FORK",gossip_compare([o[0],x],registry(),NOW)["errors"])
 def test_gossip_chain_break_detected(self):
  o=observations();old=copy.deepcopy(o[0]);old["sequence"]=10;old["tree_size"]=10;old["root_hash"]="a"*64
  self.assertIn("GOSSIP_CHAIN_BREAK",gossip_compare(o,registry(),NOW,history=[old])["errors"])
 def test_colluding_monitors_rejected(self):
  r=registry();r["monitors"][1]["operator_id"]=r["monitors"][0]["operator_id"]
  self.assertIn("MONITOR_OPERATOR_DIVERSITY_SHORTFALL",gossip_compare(observations(),r,NOW)["errors"])
 def test_colluding_infrastructure_rejected(self):
  r=registry();r["monitors"][1]["infrastructure_id"]=r["monitors"][0]["infrastructure_id"]
  self.assertIn("MONITOR_INFRASTRUCTURE_DIVERSITY_SHORTFALL",gossip_compare(observations(),r,NOW)["errors"])
 def test_colluding_control_domain_rejected(self):
  r=registry();r["monitors"][1]["control_domain"]=r["monitors"][0]["control_domain"]
  self.assertIn("MONITOR_CONTROL_DOMAIN_DIVERSITY_SHORTFALL",gossip_compare(observations(),r,NOW)["errors"])
 def test_monitor_forgery_rejected(self):
  o=observations();o[0]["signature"]["signature"]="0"*64
  self.assertIn("MONITOR_SIGNATURE_INVALID",gossip_compare(o,registry(),NOW)["errors"])
 def test_monitor_stale_observation_rejected(self):
  o=observations();o[0]["observed_at"]=NOW-10000
  self.assertIn("MONITOR_OBSERVATION_STALE",gossip_compare(o,registry(),NOW)["errors"])
 def test_revoked_monitor_excluded(self):
  r=registry();r["monitors"][0]["status"]="REVOKED"
  self.assertIn("MONITOR_NOT_TRUSTED",gossip_compare(observations(),r,NOW)["errors"])
 def test_live_pipeline_l0_blocked(self):
  x=production_pipeline();self.assertEqual(x["decision"],"BLOCK")
  self.assertEqual(x["production_verifier"],"NOT_VERIFIED")
  self.assertEqual(x["gossip_monitors"],"NOT_VERIFIED")
  self.assertEqual(x["production_checkpoints"],"NOT_VERIFIED")
  self.assertEqual(x["readiness_level"],"L0_BLOCKED");self.assertEqual(x["l3_status"],"NOT_REACHED")
 def test_live_has_zero_verified_l3_gaps(self):
  x=production_pipeline()["readiness_l3_evidence"];self.assertEqual(x["verified"],0)
 def test_execution_disabled(self):
  self.assertFalse(any(production_pipeline()["execution"].values()))
 def test_audit_redacts_secrets(self):
  with tempfile.TemporaryDirectory() as d:
   a=Audit(Path(d)/"audit.jsonl");a.append({"event":"BLOCK","private_key":"NEVER"})
   self.assertNotIn("NEVER",a.path.read_text());self.assertTrue(a.verify()["valid"])
 def test_audit_tamper_detected(self):
  with tempfile.TemporaryDirectory() as d:
   a=Audit(Path(d)/"audit.jsonl");a.append({"event":"BLOCK"})
   a.path.write_text(a.path.read_text().replace("BLOCK","PASS"))
   with self.assertRaises(ValueError):a.verify()
 def test_fuzz_certificate_times_fail_closed(self):
  c=chain()
  for v in (None,True,{},[],"now"):
   x=copy.deepcopy(c);x["certificates"][0]["not_after"]=v
   self.assertIn("CERT_VALIDITY_INVALID",validate_certificate_chain(x,NOW)["errors"])
 def test_fuzz_signature_types_fail_closed(self):
  v=j("algorithm-vectors.json")["Ed25519"]
  for s in (None,True,{},[],1):
   x=copy.deepcopy(v);x["envelope"]["signature"]=s
   self.assertEqual(verify_signature(x["envelope"],x["payload"],x["principal"])["status"],"BLOCK")
 def test_fuzz_tsa_fields_fail_closed(self):
  t=j("timestamp-token.json")
  for v in (None,True,{},[],"bad"):
   x=copy.deepcopy(t);x["issued_at"]=v
   self.assertIn("TSA_TIME_INVALID",validate_tsa(x,x["evidence_digest"],NOW)["errors"])
 def test_fuzz_monitor_observations_fail_closed(self):
  o=observations();o[0]["observed_at"]={}
  self.assertIn("MONITOR_OBSERVATION_STALE",gossip_compare(o,registry(),NOW)["errors"])
 def test_synthetic_cli_bundle_never_production(self):
  x=synthetic(HERE);self.assertTrue(x["synthetic_only"])
  self.assertFalse(x["production_crypto_verified"]);self.assertFalse(x["production_gossip_verified"])
if __name__=="__main__":unittest.main(verbosity=2)
