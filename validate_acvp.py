#!/usr/bin/env python3
"""Validate the composed ML-DSA reference (mldsa_full_ref) against the official
NIST ACVP vectors: keyGen (all), sigGen (internal interface), sigVer (internal).
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(__file__))
import mldsa_full_ref as M

AP = os.path.join(os.path.dirname(__file__), "..", "acvp")
def load(name):
    return json.load(open(os.path.join(AP, name)))

def keygen():
    pr = load("ML-DSA-keyGen-FIPS204_prompt.json")
    er = load("ML-DSA-keyGen-FIPS204_expectedResults.json")
    res = {(g["tgId"], t["tcId"]): t for g in er["testGroups"] for t in g["tests"]}
    ok = bad = 0
    for g in pr["testGroups"]:
        for t in g["tests"]:
            pk, sk = M.keygen_internal(bytes.fromhex(t["seed"]), g["parameterSet"])
            e = res[(g["tgId"], t["tcId"])]
            if pk.hex().upper()==e["pk"].upper() and sk.hex().upper()==e["sk"].upper(): ok+=1
            else: bad+=1
    print(f"keyGen  vs ACVP: {ok} pass, {bad} fail")
    return bad==0

def siggen():
    pr = load("ML-DSA-sigGen-FIPS204_prompt.json")
    er = load("ML-DSA-sigGen-FIPS204_expectedResults.json")
    res = {(g["tgId"], t["tcId"]): t for g in er["testGroups"] for t in g["tests"]}
    ok=bad=skip=0
    for g in pr["testGroups"]:
        iface=g["signatureInterface"]; ph=g.get("preHash"); emu=g.get("externalMu",False)
        internal = (iface=="internal" and not emu)
        extpure  = (iface=="external" and ph=="pure")
        if not (internal or extpure):
            skip += len(g["tests"]); continue
        ps=g["parameterSet"]
        for t in g["tests"]:
            sk=bytes.fromhex(t["sk"]); msg=bytes.fromhex(t["message"])
            rnd=bytes.fromhex(t["rnd"]) if ("rnd" in t) else bytes(32)
            if internal:
                sig=M.sign_internal(sk, msg, rnd, ps)
            else:
                ctx=bytes.fromhex(t.get("context","") or "")
                sig=M.sign(sk, msg, ctx, rnd, ps)
            if sig.hex().upper()==res[(g["tgId"],t["tcId"])]["signature"].upper(): ok+=1
            else:
                bad+=1
                if bad<=3: print("  sig mismatch", ps, iface, ph, t["tcId"])
    print(f"sigGen  vs ACVP (internal+extpure): {ok} pass, {bad} fail  ({skip} other skipped)")
    return bad==0

def sigver():
    pr = load("ML-DSA-sigVer-FIPS204_prompt.json")
    er = load("ML-DSA-sigVer-FIPS204_expectedResults.json")
    res = {(g["tgId"], t["tcId"]): t for g in er["testGroups"] for t in g["tests"]}
    ok=bad=skip=0
    for g in pr["testGroups"]:
        iface=g["signatureInterface"]; ph=g.get("preHash"); emu=g.get("externalMu",False)
        internal = (iface=="internal" and not emu)
        extpure  = (iface=="external" and ph=="pure")
        if not (internal or extpure):
            skip += len(g["tests"]); continue
        ps=g["parameterSet"]; pkg=bytes.fromhex(g["pk"]) if "pk" in g else None
        for t in g["tests"]:
            pkt = bytes.fromhex(t["pk"]) if "pk" in t else pkg
            msg=bytes.fromhex(t["message"]); sig=bytes.fromhex(t["signature"])
            if internal:
                got=M.verify_internal(pkt, msg, sig, ps)
            else:
                ctx=bytes.fromhex(t.get("context","") or "")
                got=M.verify(pkt, msg, sig, ctx, ps)
            exp=res[(g["tgId"],t["tcId"])]["testPassed"]
            if got==exp: ok+=1
            else:
                bad+=1
                if bad<=3: print("  ver mismatch",ps,iface,ph,t["tcId"],"got",got,"exp",exp)
    print(f"sigVer  vs ACVP (internal+extpure): {ok} pass, {bad} fail  ({skip} other skipped)")
    return bad==0

if __name__ == "__main__":
    a=keygen(); b=siggen(); c=sigver()
    print("ALL ACVP (keygen+internal sign/verify):", "PASS" if (a and b and c) else "FAIL")
