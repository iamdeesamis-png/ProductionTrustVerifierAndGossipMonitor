import json
from pathlib import Path
from .core import canon,hx
class Audit:
 def __init__(self,path):self.path=Path(path)
 def append(self,event):
  rows=self.path.read_text().splitlines() if self.path.exists() else []
  prev=json.loads(rows[-1])["hash"] if rows else "0"*64
  keep={k:event[k] for k in ("event","decision","status","reason","evidence_digest","monitor_count","checkpoint_digest") if k in event}
  x={"seq":len(rows)+1,"previous_hash":prev,"event":keep,"secrets_included":False}
  x["hash"]=hx(canon(x));self.path.parent.mkdir(parents=True,exist_ok=True)
  with self.path.open("a") as f:f.write(canon(x).decode()+"\n")
  return x
 def verify(self):
  prev="0"*64;n=0
  if not self.path.exists():return {"valid":True,"entries":0,"head":prev}
  for line in self.path.read_text().splitlines():
   x=json.loads(line);h=x.pop("hash")
   if x.get("seq")!=n+1 or x.get("previous_hash")!=prev or hx(canon(x))!=h:raise ValueError("audit chain invalid")
   prev=h;n+=1
  return {"valid":True,"entries":n,"head":prev}
