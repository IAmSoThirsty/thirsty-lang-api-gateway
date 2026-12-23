"""Native route decisions and bounded JSON decoding at the host boundary."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent
CAP = 8192
RESPONSE_CAP = 16384
SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z",re.ASCII)
REPORT_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}\Z",re.ASCII)
ROUTE = {"catalog_status","catalog_list","catalog_item","post_report"}
DENIAL = {404:{"version_unknown","route_unknown"},405:{"method_not_allowed"},
          401:{"credential_required"},403:{"report_grant_required"},422:{"invalid_report"}}


class InputError(ValueError):
    pass


class GateUnavailable(Exception):
    pass


def canonical(value):
    return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")


def sha(value):
    return hashlib.sha256(value).hexdigest()


def strict_pairs(pairs):
    values={}
    for k,v in pairs:
        if k in values:
            raise ValueError("duplicate_json_key")
        values[k]=v
    return values


def no_constant(_):
    raise ValueError("not_finite")


def parse(data):
    try:
        return json.loads(data.decode("utf-8"),object_pairs_hook=strict_pairs,parse_constant=no_constant)
    except (ValueError,TypeError,RecursionError) as exc:
        raise InputError("invalid_json") from exc


def path_segments(target):
    if not isinstance(target,str) or not target.startswith("/") or len(target)>240:
        raise InputError("invalid_path")
    # No percent-encoded segments, query, alternate authorities, dot segments or cross-origin URLs.
    pieces=target[1:].split("/")
    if not 1<=len(pieces)<=4 or any(not SEGMENT.fullmatch(p) for p in pieces):
        raise InputError("invalid_path")
    return pieces


def facts(method,segments,role,body):
    valid=(isinstance(body,dict) and body.keys()=={"report","qty"}
           and isinstance(body["report"],str) and REPORT_LABEL.fullmatch(body["report"])
           and type(body["qty"]) is int)
    return {"method":method,"version":segments[0],
            "group":segments[1] if len(segments)>=2 else "",
            "leaf":segments[2] if len(segments)>=3 else "",
            "depth":len(segments),"role":role,"body_shape":bool(valid),
            "report":body["report"] if valid else "","qty":body["qty"] if valid and -10000<=body["qty"]<=10000 else 0}


class Native:
    def __init__(self,runtime="thirsty"):
        exe=shutil.which(str(runtime))
        if not exe:
            raise GateUnavailable("runtime_not_found")
        self.exe=str(Path(exe).absolute())
        try:
            p=subprocess.run([self.exe,"--version"],capture_output=True,timeout=40,check=False)
            if p.returncode or p.stderr or p.stdout != b"Thirsty-Lang 0.9.25\n":
                raise ValueError
        except (ValueError,OSError,subprocess.TimeoutExpired) as exc:
            raise GateUnavailable("runtime_unavailable") from exc
        self.policy_sha=sha((ROOT/"routes.tarl").read_bytes())
        self.adapter_sha=sha(canonical({name:sha((ROOT/name).read_bytes()) for name in
                            ("runtime.py","gateway.py","cli.py","routes.thirsty")}))

    def decide(self,data):
        try:
            p=subprocess.run([self.exe,"run","--policy",str(ROOT/"routes.tarl"),
                      "--authority","gateway:"+data["role"],"--max-stdin-bytes","1024",
                      "--max-stdout-bytes","1024","--max-steps","10000",str(ROOT/"routes.thirsty")],
                      input=canonical(data)+b"\n",capture_output=True,check=False,timeout=40)
            if p.returncode or p.stderr or not p.stdout:
                raise ValueError
            d=parse(p.stdout)
            if not isinstance(d,dict):
                raise ValueError
            action=d["action"]
            if action=="deny":
                if d.keys()=={"action","status","reason"} and d["reason"] in DENIAL.get(d["status"],()):
                    return d
                raise ValueError
            if (action not in ROUTE or d["view"]!=data["version"]
                    or not (d["view"] in {"v1","v2"})):
                raise ValueError
            if action=="post_report":
                if (d.keys()!={"action","view","upstream_body"}
                        or d["upstream_body"]!={"label":data["report"],"units":data["qty"]}):
                    raise ValueError
            elif d.keys()!={"action","view"}:
                raise ValueError
            return d
        except (ValueError,TypeError,KeyError,OSError,subprocess.TimeoutExpired) as exc:
            raise GateUnavailable("authorization_unavailable") from exc
