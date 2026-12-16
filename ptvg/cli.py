import argparse,json,hashlib
from pathlib import Path
from .core import *
from .audit import Audit
OUT=Path(__file__).resolve().parent.parent/"examples"
FIX=Path(__file__).resolve().parent.parent/"fixtures/synthetic"
def write(p,x):p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(x,indent=2,sort_keys=True)+"\n")
def synthetic(base):
 f=base/"fixtures/synthetic";now=1900000000
 alg=json.loads((f/"algorithm-vectors.json").read_text())
 sigs={k:verify_signature(v["envelope"],v["payload"],v["principal"]) for k,v in alg.items()}
 chain=validate_certificate_chain(readj(f/"certificate-chain.json"),now,"codeSigning","CN=Repo31 Synthetic Leaf")
 rev=validate_revocation(readj(f/"revocation-good.json"),readj(f/"certificate-chain.json")["certificates"][0],now)
 tsa=readj(f/"timestamp-token.json")
 ts=validate_tsa(tsa,tsa["evidence_digest"],now)
 registry=readj(f/"monitor-registry.json");obs=json.loads((f/"monitor-observations.json").read_text())["observations"]
 gossip=gossip_compare(obs,registry,now)
 return {"schema":"SyntheticProductionTrustVerification/1","synthetic_only":True,"algorithm_vectors":sigs,
 "certificate_chain":chain,"revocation":rev,"timestamp":ts,"gossip":gossip,
 "production_crypto_verified":False,"production_certificate_chain_verified":False,
 "production_revocation_verified":False,"production_timestamp_verified":False,"production_gossip_verified":False,
 "execution":{"deployment_permitted":False,"deployment_executed":False,"release_executed":False}}
def main():
 ap=argparse.ArgumentParser(prog="ptvg");sp=ap.add_subparsers(dest="cmd",required=True)
 for n in ("preflight","evaluate-live","simulate-synthetic","verify-audit","verify-bundle","verify-gossip"):sp.add_parser(n)
 a=ap.parse_args();base=Path(__file__).resolve().parent.parent
 if a.cmd=="preflight":print(json.dumps(upstream_preflight(),indent=2));return
 if a.cmd=="verify-audit":print(json.dumps(Audit(OUT/"integration-audit.jsonl").verify(),indent=2));return
 if a.cmd=="verify-gossip":
  print(json.dumps(readj(OUT/"live-gossip-report.json"),indent=2));return
 if a.cmd=="simulate-synthetic":
  x=synthetic(base);write(OUT/"synthetic-trust-gossip-simulation.json",x);print(json.dumps(x,indent=2));return
 if a.cmd=="verify-bundle":
  b=readj(OUT/"offline-trust-gossip-bundle.json");h=b.pop("bundle_sha256","")
  print(json.dumps({"valid":hashlib.sha256(canon(b)).hexdigest()==h,"bundle_sha256":h},indent=2));return
 live=production_pipeline();write(OUT/"live-production-trust-gossip-decision.json",live)
 audit=Audit(OUT/"integration-audit.jsonl");audit.append({"event":"LIVE_PRODUCTION_TRUST_GOSSIP_EVALUATED","decision":"BLOCK","status":"NOT_VERIFIED","reason":"No production verifier, certificate chain, TSA or independent monitors"})
 gossip={"decision":"NOT_VERIFIED","valid":False,"accepted_observations":0,"errors":["NO_PRODUCTION_MONITOR_REGISTRY_OR_OBSERVATIONS"]}
 write(OUT/"live-gossip-report.json",gossip)
 bundle={"schema":"ProductionTrustVerifierGossipOfflineBundle/1","live_decision":live,"gossip":gossip,
 "audit":audit.verify(),"upstream":upstream_preflight(),"synthetic_fixture_separate":True,
 "execution":{"deployment_permitted":False,"deployment_executed":False,"release_executed":False}}
 bundle["bundle_sha256"]=hashlib.sha256(canon(bundle)).hexdigest()
 write(OUT/"offline-trust-gossip-bundle.json",bundle);print(json.dumps(live,indent=2))
if __name__=="__main__":main()
