from __future__ import annotations
import hashlib,hmac,json,re
from pathlib import Path
from typing import Any
ROOT=Path.home()/"work"
UPSTREAMS=("GateProof","TransportProof","ApkProof","CommsProof","IdentityProof","SignProof","DependencyProof","BuildProof","ReleaseGateProof","ArtifactBindingProof","AttestationProof","TransparencyProof","RoundTable","PluginProof","PolicyProof","AuthorityProof","ExecutionProof","BoundaryProof","TrustAnchorProof","WitnessProof","ContinuityProof","RecoveryProof","AcceptanceProof","ReadinessProof","FoundationProof","SystemProof","DeploymentProof","DeploymentAuthorityProof","ProductionIdentityTrustProof","IndependentWitnessProof","ProductionTransparencyWitnessIntegration")
HEX=re.compile(r"^[0-9a-f]{64}$")
ALGORITHMS={
 "Ed25519":{"production_verifier":"NOT_IMPLEMENTED","signature_shape":"64-byte signature; 32-byte public key"},
 "ECDSA-P256-SHA256":{"production_verifier":"NOT_IMPLEMENTED","signature_shape":"DER or fixed-width P-256 r,s; 32-byte coordinate public key"},
 "RSA-PSS-SHA256":{"production_verifier":"NOT_IMPLEMENTED","signature_shape":"modulus-width signature; RSA public modulus/exponent"},
}
def canon(x:Any)->bytes:return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def sha(b:bytes)->bytes:return hashlib.sha256(b).digest()
def hx(b:bytes)->str:return sha(b).hex()
def digest(x)->str:return hx(canon(x))
def is_hash(x):return isinstance(x,str) and bool(HEX.fullmatch(x))
def readj(p):
 try:
  x=json.loads(Path(p).read_text());return x if isinstance(x,dict) else {}
 except Exception:return {}
def filehash(p):return hx(Path(p).read_bytes())
def upstream_preflight(base=ROOT):
 rows=[]
 for n in UPSTREAMS:
  p=base/n;mf=p/"MANIFEST.sha256";errs=[]
  if not mf.is_file():errs=["MANIFEST_MISSING"]
  else:
   for i,line in enumerate(mf.read_text().splitlines(),1):
    if not line.strip():continue
    m=re.match(r"^([0-9a-fA-F]{64})\s+(.+)$",line)
    if not m:errs.append(f"LINE_{i}_MALFORMED");continue
    rel=m.group(2).strip().lstrip("*");q=(p/rel).resolve()
    try:q.relative_to(p.resolve())
    except ValueError:errs.append("PATH_ESCAPE");continue
    if not q.is_file():errs.append("FILE_MISSING:"+rel)
    elif filehash(q)!=m.group(1).lower():errs.append("HASH_MISMATCH:"+rel)
  rows.append({"repository":n,"valid":not errs,"errors":errs,"manifest_sha256":filehash(mf) if mf.is_file() else None})
 return {"count":len(rows),"valid":len(rows)==31 and all(x["valid"] for x in rows),"repositories":rows}
def fixture_mac(payload,fp):return hmac.new(("PTVG-SYNTHETIC-ONLY:"+fp).encode(),canon(payload),hashlib.sha256).hexdigest()
def verify_signature(envelope,payload,principal):
 alg=envelope.get("algorithm")
 if alg not in ALGORITHMS:return {"status":"BLOCK","production":False,"reason":"Algorithm not allowlisted"}
 if envelope.get("synthetic") is not True or principal.get("synthetic") is not True:
  return {"status":"NOT_VERIFIED","production":False,"reason":"Production cryptographic verifier/key custody are not implemented"}
 fp=principal.get("key_fingerprint","")
 sig=envelope.get("signature")
 ok=bool(fp) and envelope.get("key_fingerprint")==fp and isinstance(sig,str) and hmac.compare_digest(sig,fixture_mac({"algorithm":alg,"payload":payload},fp))
 return {"status":"PASS_SYNTHETIC_ONLY" if ok else "BLOCK","production":False,"algorithm_shape":ALGORITHMS[alg]["signature_shape"],"reason":"Synthetic HMAC fixture only; does not implement or validate the named production algorithm."}
def cert_payload(c):
 return {k:c.get(k) for k in ("schema","serial","subject","issuer","not_before","not_after","key_usage","extended_key_usage","is_ca","path_len","name_constraints","public_key_fingerprint","signature_algorithm","issuer_key_fingerprint")}
def verify_cert_signature(c,issuer):
 sig=c.get("synthetic_signature",{})
 if sig.get("synthetic") is not True or issuer.get("synthetic") is not True:return False
 return sig.get("key_fingerprint")==issuer.get("key_fingerprint") and hmac.compare_digest(sig.get("signature",""),fixture_mac(cert_payload(c),issuer.get("key_fingerprint","")))
def validate_certificate_chain(chain,now,expected_purpose="codeSigning",expected_name=None):
 e=[]
 if chain.get("schema")!="SyntheticCertificateChain/1":e.append("CERT_CHAIN_SCHEMA_INVALID")
 certs=chain.get("certificates",[])
 if len(certs)<2:e.append("CERT_CHAIN_TOO_SHORT")
 seen=set()
 for i,c in enumerate(certs):
  serial=c.get("serial")
  if not serial or serial in seen:e.append("CERT_SERIAL_MISSING_OR_DUPLICATE")
  seen.add(serial)
  if not isinstance(c.get("not_before"),int) or isinstance(c.get("not_before"),bool) or not isinstance(c.get("not_after"),int) or isinstance(c.get("not_after"),bool):e.append("CERT_VALIDITY_INVALID")
  else:
   if now<c["not_before"]:e.append("CERT_NOT_YET_VALID")
   if now>c["not_after"]:e.append("CERT_EXPIRED")
  if i<len(certs)-1:
   issuer=certs[i+1]
   if c.get("issuer")!=issuer.get("subject"):e.append("CERT_ISSUER_SUBJECT_MISMATCH")
   if c.get("issuer_key_fingerprint")!=issuer.get("key_fingerprint"):e.append("CERT_ISSUER_KEY_BINDING_MISMATCH")
   if not issuer.get("is_ca"):e.append("CERT_ISSUER_NOT_CA")
   if "keyCertSign" not in issuer.get("key_usage",[]):e.append("CERT_ISSUER_KEY_USAGE_INVALID")
   if issuer.get("path_len") is not None and (i-1)>issuer["path_len"]:e.append("CERT_PATH_LENGTH_EXCEEDED")
   if not verify_cert_signature(c,issuer):e.append("CERT_SIGNATURE_NOT_VERIFIED")
  else:
   if not c.get("is_ca"):e.append("ROOT_NOT_CA")
   if "keyCertSign" not in c.get("key_usage",[]):e.append("ROOT_KEY_USAGE_INVALID")
   if c.get("issuer")!=c.get("subject"):e.append("ROOT_NOT_SELF_ISSUED")
   if not verify_cert_signature(c,c):e.append("ROOT_SELF_SIGNATURE_NOT_VERIFIED")
  if i==0 and expected_purpose not in c.get("extended_key_usage",[]):e.append("LEAF_PURPOSE_MISMATCH")
  if i==0 and expected_name and c.get("subject")!=expected_name:e.append("LEAF_NAME_MISMATCH")
  if i>0 and i<len(certs)-1 and not c.get("is_ca"):e.append("INTERMEDIATE_NOT_CA")
 # Root/intermediate constraints are represented as permitted exact subject suffixes for this offline model.
 if certs:
  leaf=certs[0]
  for issuer in certs[1:]:
   nc=issuer.get("name_constraints",{})
   permitted=nc.get("permitted_subject_suffixes",[])
   excluded=nc.get("excluded_subject_suffixes",[])
   if permitted and not any(leaf.get("subject","").endswith(x) for x in permitted):e.append("CERT_NAME_CONSTRAINT_NOT_PERMITTED")
   if any(leaf.get("subject","").endswith(x) for x in excluded):e.append("CERT_NAME_CONSTRAINT_EXCLUDED")
 return {"valid":not e,"status":"PASS_SYNTHETIC_ONLY" if not e else "BLOCK","production_chain_verified":False,"chain_length":len(certs),"errors":list(dict.fromkeys(e))}
def validate_revocation(record,cert,now,max_age=3600):
 e=[]
 if record.get("schema") not in ("SyntheticCRL/1","SyntheticOCSP/1"):e.append("REVOCATION_SCHEMA_INVALID")
 if record.get("serial")!=cert.get("serial"):e.append("REVOCATION_CERT_BINDING_INVALID")
 if not isinstance(record.get("this_update"),int) or not isinstance(record.get("next_update"),int):e.append("REVOCATION_TIME_INVALID")
 else:
  if now<record["this_update"] or now>record["next_update"] or now-record["this_update"]>max_age:e.append("REVOCATION_DATA_STALE")
 if record.get("status")=="REVOKED":e.append("CERT_REVOKED")
 if record.get("status")=="SUSPENDED":e.append("CERT_SUSPENDED")
 if record.get("status") not in ("GOOD","REVOKED","SUSPENDED"):e.append("REVOCATION_STATUS_UNKNOWN")
 if record.get("synthetic") is not True or record.get("signature_valid") is not True:e.append("REVOCATION_AUTHENTICITY_NOT_VERIFIED")
 return {"valid":not e,"status":"PASS_SYNTHETIC_ONLY" if not e else "BLOCK","production_revocation_verified":False,"errors":e}
def tsa_payload(t):
 return {k:t.get(k) for k in ("schema","authority_id","tsa_fingerprint","evidence_digest","issued_at","nonce","policy_oid")}
def validate_tsa(token,evidence_digest,now,max_age=300,max_skew=60):
 e=[]
 if token.get("schema")!="SyntheticTimestampToken/1":e.append("TSA_SCHEMA_INVALID")
 if token.get("evidence_digest")!=evidence_digest:e.append("TSA_EVIDENCE_BINDING_INVALID")
 if not is_hash(token.get("tsa_fingerprint")):e.append("TSA_FINGERPRINT_INVALID")
 if not isinstance(token.get("issued_at"),int) or isinstance(token.get("issued_at"),bool):e.append("TSA_TIME_INVALID")
 else:
  if token["issued_at"]>now+max_skew:e.append("TSA_FROM_FUTURE")
  if now-token["issued_at"]>max_age:e.append("TSA_STALE")
 if not token.get("nonce"):e.append("TSA_NONCE_MISSING")
 if token.get("synthetic") is not True or token.get("signature_valid") is not True:e.append("TSA_SIGNATURE_NOT_VERIFIED")
 core=tsa_payload(token)
 if token.get("token_digest")!=digest(core):e.append("TSA_TOKEN_DIGEST_INVALID")
 return {"valid":not e,"status":"PASS_SYNTHETIC_ONLY" if not e else "BLOCK","production_timestamp_verified":False,"errors":e}
def checkpoint_payload(c):
 return {k:c.get(k) for k in ("schema","log_id","tree_id","tree_size","root_hash","sequence","previous_root","timestamp","log_operator","checkpoint_id","trust_anchor_fingerprint","tsa_token_digest")}
def monitor_payload(m):
 return {k:m.get(k) for k in ("monitor_id","operator_id","infrastructure_id","control_domain","key_fingerprint","status","trust_status")}
def verify_monitor_record(m,observation):
 env=observation.get("signature",{})
 payload={k:observation.get(k) for k in ("monitor_id","checkpoint_digest","observed_at","source","tree_size","root_hash","sequence")}
 result=verify_signature(env,payload,m)
 return result["status"]=="PASS_SYNTHETIC_ONLY"
def gossip_compare(observations,registry,now,max_age=300,history=None):
 errs=[];byid={m.get("monitor_id"):m for m in registry.get("monitors",[])}
 accepted=[];operators=set();infra=set();domains=set();heads={}
 for o in observations:
  m=byid.get(o.get("monitor_id"))
  if not m:errs.append("UNKNOWN_MONITOR");continue
  if m.get("status")!="ACTIVE" or m.get("trust_status")!="VERIFIED":errs.append("MONITOR_NOT_TRUSTED");continue
  if not isinstance(o.get("observed_at"),int) or now-o.get("observed_at")>max_age or o.get("observed_at")>now+60:errs.append("MONITOR_OBSERVATION_STALE");continue
  if not verify_monitor_record(m,o):errs.append("MONITOR_SIGNATURE_INVALID");continue
  accepted.append(o);operators.add(m.get("operator_id"));infra.add(m.get("infrastructure_id"));domains.add(m.get("control_domain"))
  k=(o.get("log_id"),o.get("tree_id"),o.get("tree_size"),o.get("sequence"))
  old=heads.get(k)
  if old and old.get("root_hash")!=o.get("root_hash"):errs.append("GOSSIP_SPLIT_VIEW_FORK")
  elif old and (old.get("root_hash")!=o.get("root_hash") or old.get("checkpoint_digest")!=o.get("checkpoint_digest")):errs.append("GOSSIP_SPLIT_VIEW_FORK")
  heads[k]=o
 for old in history or []:
  for o in accepted:
   if old.get("log_id")==o.get("log_id") and old.get("tree_id")==o.get("tree_id"):
    if o.get("sequence",0)<old.get("sequence",0) or o.get("tree_size",0)<old.get("tree_size",0):errs.append("GOSSIP_ROLLBACK")
    if o.get("sequence")==old.get("sequence") and (o.get("root_hash")!=old.get("root_hash") or o.get("checkpoint_digest")!=old.get("checkpoint_digest")):errs.append("GOSSIP_SPLIT_VIEW_FORK")
    if o.get("sequence",0)>old.get("sequence",0) and o.get("previous_root")!=old.get("root_hash"):errs.append("GOSSIP_CHAIN_BREAK")
 if len(operators)<registry.get("minimum_distinct_operators",2):errs.append("MONITOR_OPERATOR_DIVERSITY_SHORTFALL")
 if len(infra)<registry.get("minimum_distinct_infrastructures",2):errs.append("MONITOR_INFRASTRUCTURE_DIVERSITY_SHORTFALL")
 if len(domains)<registry.get("minimum_distinct_control_domains",2):errs.append("MONITOR_CONTROL_DOMAIN_DIVERSITY_SHORTFALL")
 return {"valid":not errs,"decision":"PASS_SYNTHETIC_ONLY" if not errs else "BLOCK","production_gossip_verified":False,
 "accepted_observations":len(accepted),"distinct_operators":len(operators),"distinct_infrastructures":len(infra),
 "distinct_control_domains":len(domains),"errors":list(dict.fromkeys(errs))}
def production_pipeline(base=ROOT):
 r30=readj(base/"ProductionTransparencyWitnessIntegration/examples/live-production-transparency-witness-decision.json")
 r29=readj(base/"IndependentWitnessProof/examples/live-independent-witness-decision.json")
 r28=readj(base/"ProductionIdentityTrustProof/examples/live-identity-trust-decision.json")
 r18=readj(base/"TrustAnchorProof/examples/live-trust-anchor-decision.json")
 r23=readj(base/"ReadinessProof/examples/live-readiness-report.json")
 gaps={g.get("id"):g for g in r23.get("gaps",[])}
 l3=[]
 for gid in ("independent-witnesses","transparency-checkpoint","authenticated-attestation","signer-binding","dependency-policy","trust-anchors","production-identity"):
  g=gaps.get(gid,{})
  l3.append({"gap_id":gid,"upstream_status":g.get("status","NOT_VERIFIED"),"live_evidence":g.get("live_evidence","MISSING"),"verified":False})
 return {"schema":"ProductionTrustVerifierGossipLiveDecision/1","decision":"BLOCK",
 "production_verifier":"NOT_VERIFIED","gossip_monitors":"NOT_VERIFIED","production_checkpoints":"NOT_VERIFIED",
 "witness_identities":"NOT_VERIFIED","production_cosignatures":"NOT_VERIFIED","live_quorum":0,
 "readiness_level":r23.get("readiness",{}).get("level","L0_BLOCKED"),"l3_status":"NOT_REACHED",
 "upstream":{"repo30_decision":r30.get("decision","NOT_VERIFIED"),"repo30_checkpoints":r30.get("production_checkpoints","NOT_VERIFIED"),
 "repo30_gossip":r30.get("gossip_monitor","NOT_VERIFIED"),"repo29_witness_status":r29.get("witness_status","NOT_VERIFIED"),
 "repo29_quorum":r29.get("quorum",0),"repo28_identity":r28.get("production_identity",{}).get("status","NOT_VERIFIED"),
 "trust_anchor_decision":r18.get("decision","NOT_VERIFIED")},
 "readiness_l3_evidence":{"schema":"ReadinessL3TechnicalAssuranceEvidence/1","required":len(l3),"verified":0,"gaps":l3},
 "blockers":["NO_PRODUCTION_ASYMMETRIC_VERIFIER_OR_PROVISIONED_TRUST_KEYS","NO_VERIFIED_PRODUCTION_CERTIFICATE_CHAIN","NO_FRESH_AUTHENTICATED_REVOCATION_STATUS","NO_AUTHENTICATED_PRODUCTION_TSA_TOKEN","NO_INDEPENDENT_PRODUCTION_GOSSIP_MONITORS","NO_PRODUCTION_SIGNED_TREE_HEADS_OR_CHECKPOINT_OBSERVATIONS","NO_PRODUCTION_WITNESS_QUORUM","READINESS_L0_BLOCKED","L3_NOT_REACHED"],
 "execution":{"deployment_permitted":False,"deployment_executed":False,"release_executed":False}}
