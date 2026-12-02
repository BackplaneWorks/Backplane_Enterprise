#!/usr/bin/env python3
"""The cloud account's machine limit, reached through the product, against a deployed server.

Nothing in the product limits how many Cloud Hubs one person runs at once (only the monthly minute cap), so the
ceiling is the cloud account's own vCPU quota. This makes and wakes hubs six at a time until a Wake is refused
(never more than --cap), and checks: the refusal is a plain 409 and not a 502; the refused hub is not left stuck;
how many of the concurrent boots connect; and that once two hubs are deleted the refused one wakes with no Stop in
between. Everything it made is deleted and what is still listed is printed.

RUN ONLY with someone able to see the cloud account itself (aws ec2 describe-instances): it launches dozens of
machines, and an instance the server lost track of would otherwise run unseen. While it runs nobody else can
launch a hub on that account.

  python3 e2e/live-cloud-hub/quota.py --api https://enterprise.example.com --token-file ~/.../user.token [--cap 36]
"""
import argparse,json,time,urllib.request,urllib.error,os,threading
_a=argparse.ArgumentParser(); _a.add_argument("--api",required=True); _a.add_argument("--token-file",required=True); _a.add_argument("--cap",type=int,default=36)
_o=_a.parse_args()
api=_o.api.rstrip("/"); tok=open(os.path.expanduser(_o.token_file)).read().strip(); T0=time.time()
def req(m,p,b=None,t=60):
    h={"Authorization":"Bearer "+tok}; d=None
    if b is not None: d=json.dumps(b).encode(); h["Content-Type"]="application/json"
    try:
        with urllib.request.urlopen(urllib.request.Request(api+p,data=d,method=m,headers=h),timeout=t) as r: return r.status,r.read().decode(errors="replace")
    except urllib.error.HTTPError as e: return e.code,e.read().decode(errors="replace")
    except Exception as e: return 0,str(e)[:80]
def say(*a): print(time.strftime("%H:%M:%S",time.gmtime()),f"[{int(time.time()-T0):4d}s]",*a,flush=True)
def rows():
    s,b=req("GET","/v1/vms"); return {v["id"]:v for v in (json.loads(b) if s==200 else [])}
me=json.loads(req("GET","/v1/me")[1])["userId"]; vms=[]; woke=[]; refused=[]; lock=threading.Lock(); CAP=_o.cap; tag=int(T0)%10000
def one(i):
    s,b=req("POST","/v1/vms",{"name":f"e2e-fable-quota-{tag}-{i:02d}","assignedUserId":me,"alwaysOn":False})
    if s!=200: say("create",i,s,b[:160]); return
    vm=json.loads(b)["id"]
    with lock: vms.append(vm)
    s,b=req("POST",f"/v1/vms/{vm}/wake",None,90)
    with lock: (woke if s==200 else refused).append((vm,s,b[:260]))
try:
    i=0
    while i<CAP and not refused:
        ts=[threading.Thread(target=one,args=(i+k,)) for k in range(6)]; [t.start() for t in ts]; [t.join() for t in ts]; i+=6
        say(f"asked {i}: woke {len(woke)}, refused {len(refused)}")
    for vm,s,b in refused[:3]: say("REFUSED",s,b)
    say("statuses of refusals:",sorted(set(s for _,s,_ in refused)))
    if refused:
        rv=refused[0][0]; r=rows().get(rv,{}); say("refused hub row:",r.get("state"),r.get("tunnelState"))
        say("wake refused hub again at once:",req("POST",f"/v1/vms/{rv}/wake",None,90)[0:2][0])
    end=time.time()+240; conn=0
    while time.time()<end:
        r=rows(); conn=sum(1 for v,_,_ in woke if r.get(v,{}).get("tunnelState")=="connected_mtls")
        if conn==len(woke): break
        time.sleep(10)
    say(f"connected {conn} of {len(woke)} woken hubs after {int(time.time()-T0)}s")
    if refused:
        # free two machines, then the refused hub must start with no Stop in between
        for vm,_,_ in woke[:2]: say("delete one running hub",req("DELETE",f"/v1/vms/{vm}",None,90)[0])
        ok=None; end=time.time()+240
        while time.time()<end:
            s,b=req("POST",f"/v1/vms/{rv}/wake",None,90)
            if s==200: ok=time.time(); break
            last=b[:200]; time.sleep(15)
        say("refused hub woke after capacity was freed:", bool(ok), "" if ok else last)
finally:
    left=list(vms); end=time.time()+600
    while left and time.time()<end:
        nxt=[]
        for vm in left:
            s,b=req("DELETE",f"/v1/vms/{vm}",None,90)
            if s not in (200,404): nxt.append(vm)
        left=nxt
        if left: time.sleep(10)
    mine=[v["name"] for v in rows().values() if "e2e-fable-quota" in v.get("name","")]
    say(f"made {len(vms)} hubs; could not delete {len(left)}; still listed: {mine}")
