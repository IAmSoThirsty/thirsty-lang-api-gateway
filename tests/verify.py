"""Real loopback gateway and backend tests against the wheel/source/install."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator, FormatChecker

from tl_gateway import runtime
from tl_gateway.cli import token_file
from tl_gateway.fixture import FixtureServer
from tl_gateway.gateway import Gateway, Server
from tl_gateway.runtime import canonical

ROOT=Path(__file__).resolve().parents[1]
CLI=[str(Path(sys.executable).parent/"tl-gateway")] if os.getenv("GATEWAY_INSTALLED") else [sys.executable,"-m","tl_gateway.cli"]
SCHEMA=json.loads((ROOT/"contracts/host-adapter.schema.json").read_text())
TOKENS={"reader":"local-fixture-reader-only","editor":"local-fixture-editor-only"}


def validate(obj,kind):
    Draft202012Validator({"$defs":SCHEMA["$defs"],"$ref":f"#/$defs/{kind}"},format_checker=FormatChecker()).validate(obj)


@contextmanager
def service(server):
    thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.03},daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(3)


def request(port,method,path,body=None,role=None,headers=None):
    headers={} if headers is None else dict(headers)
    if role is not None:
        headers["Authorization"]="Bearer "+TOKENS.get(role,role)
    if isinstance(body,dict):
        body=canonical(body)
        headers.setdefault("Content-Type","application/json")
    conn=http.client.HTTPConnection("127.0.0.1",port,timeout=55)
    try:
        conn.request(method,path,body=body,headers=headers)
        r=conn.getresponse()
        payload=json.loads(r.read())
        return r.status,payload,{k.lower():v for k,v in r.getheaders()}
    finally:
        conn.close()


class Clock:
    def __init__(self):
        self.now=10.0
    def __call__(self):
        return self.now


@contextmanager
def topology(concurrency=8,**options):
    with service(FixtureServer(0,"primary")) as primary, service(FixtureServer(0,"secondary")) as secondary:
        gateway=Gateway(primary.server_port,secondary.server_port,tokens=TOKENS,**options)
        with service(Server(0,gateway,concurrency)) as server:
            yield gateway,server.server_port,primary,secondary


class Verify(unittest.TestCase):
    def test_01_executable_cli_real_end_to_end(self):
        with service(FixtureServer(0,"primary")) as p, service(FixtureServer(0,"secondary")) as s, tempfile.TemporaryDirectory() as temp:
            f=Path(temp,"fixture-credentials")
            f.write_bytes(canonical(TOKENS))
            f.chmod(0o600)
            args=["--primary-port",str(p.server_port),"--secondary-port",str(s.server_port),"--token-file",str(f)]
            reg=subprocess.run([*CLI,"registration",*args],capture_output=True,check=False,timeout=55)
            self.assertEqual(reg.returncode,0,reg.stderr)
            validate(json.loads(reg.stdout),"register")
            proc=subprocess.Popen([*CLI,"serve",*args,"--listen-port","0"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout,selectors.EVENT_READ)
                    self.assertTrue(selector.select(55),"CLI did not open")
                line=proc.stdout.readline().decode().strip()
                self.assertTrue(line.startswith("tl-gateway listening on 127.0.0.1:"),line)
                port=int(line.rsplit(":",1)[1])
                state,data,_=request(port,"GET","/v1/catalog")
                self.assertEqual((state,data["source"]),(200,"primary"))
                report=json.loads((ROOT/"fixtures/report.json").read_text())
                state,data,_=request(port,"POST","/v1/report",report,"editor")
                self.assertEqual((state,data["report"]),(200,{"label":"Sample inventory","units":5}))
            finally:
                if proc.poll() is None:
                    proc.terminate()
                proc.communicate(timeout=8)

    def test_02_native_route_precedence_version_and_no_dispatch(self):
        with topology(cache_ttl=0,stale_ttl=0) as (g,port,p,s):
            a,b,h=request(port,"GET","/v1/catalog/status")
            self.assertEqual((a,b),(200,{"version":"v1","source":"primary","label":"primary status"}))
            self.assertEqual(h["x-cache"],"miss")
            self.assertEqual(p.snapshot(),[("GET","/fixture/status",False)])
            a,b,_=request(port,"GET","/v2/catalog/test_42")
            self.assertEqual((a,b),(200,{"api_version":2,"handled_by":"primary","item":{"display":"primary item test_42"}}))
            self.assertEqual(p.snapshot()[-1],("GET","/fixture/items/test_42",False))
            before=len(p.snapshot())+len(s.snapshot())
            a,b,_=request(port,"GET","/v3/catalog")
            self.assertEqual((a,b),(404,{"error":"version_unknown"}))
            self.assertEqual(len(p.snapshot())+len(s.snapshot()),before)
            self.assertEqual(g.audit[-1]["effect_state"],"NOT_EXECUTED")

    def test_03_auth_semantics_and_transform(self):
        with topology() as (g,port,p,s):
            for role,qty,status,error in ((None,5,401,"credential_required"),("reader",5,403,"report_grant_required"),
                                          ("editor",0,422,"invalid_report"),("editor",True,422,"invalid_report"),
                                          ("wrong-fixture-token",5,401,"credential_invalid")):
                ret,resp,_=request(port,"POST","/v1/report",{"report":"Sales","qty":qty},role)
                self.assertEqual((ret,resp),(status,{"error":error}))
            self.assertFalse(p.snapshot() or s.snapshot())
            for row in g.audit:
                self.assertEqual(row["effect_state"],"NOT_EXECUTED")
                validate(row,"receipt")
            ret,out,h=request(port,"POST","/v1/report",{"report":"Sales","qty":5},"editor")
            self.assertEqual((ret,out),(200,{"version":"v1","source":"primary","report":{"label":"Sales","units":5}}))
            self.assertEqual(p.snapshot(),[("POST","/fixture/report",False)])
            self.assertEqual(h["x-request-id"],g.audit[-1]["request_id"])
            self.assertNotIn(TOKENS["editor"],repr(g.audit))

    def test_04_round_robin_two_upstreams_and_read_failover(self):
        with topology(cache_ttl=0,stale_ttl=0) as (g,port,p,s):
            a=request(port,"GET","/v1/catalog")
            b=request(port,"GET","/v1/catalog")
            self.assertEqual((a[1]["source"],b[1]["source"]),("primary","secondary"))
            p.failure=True
            fallback=request(port,"GET","/v1/catalog")
            self.assertEqual((fallback[0],fallback[1]["source"]),(200,"secondary"))
            self.assertEqual(len(p.snapshot()),2)
            self.assertEqual(len(s.snapshot()),2)

    def test_05_fresh_stale_open_and_half_open(self):
        clock=Clock()
        with topology(cache_ttl=1,stale_ttl=10,failures=1,cooldown=2,clock=clock) as (g,port,p,s):
            get=lambda:request(port,"GET","/v1/catalog/status")
            self.assertEqual(get()[2]["x-cache"],"miss")
            clock.now=10.5
            self.assertEqual(get()[2]["x-cache"],"hit")
            self.assertEqual(len(p.snapshot()),1)
            clock.now=11.1
            p.failure=True
            self.assertEqual(get()[2]["x-cache"],"stale")
            self.assertEqual(len(p.snapshot()),2)
            clock.now=11.2
            self.assertEqual(get()[2]["x-cache"],"stale")
            self.assertEqual(len(p.snapshot()),2)
            clock.now=13.2
            p.failure=False
            self.assertEqual(get()[2]["x-cache"],"miss")
            self.assertEqual(len(p.snapshot()),3)
            clock.now=24.3
            p.failure=True
            self.assertEqual(get()[:2],(503,{"error":"upstream_unavailable"}))
            self.assertFalse(s.snapshot())

    def test_06_rate_limits_before_upstream(self):
        clock=Clock()
        with topology(rate=1,window=2,cache_ttl=0,stale_ttl=0,clock=clock) as (g,port,p,s):
            get=lambda:request(port,"GET","/v1/catalog/status")
            self.assertEqual(get()[0],200)
            clock.now=10.5
            code,body,h=get()
            self.assertEqual((code,body),(429,{"error":"rate_limited"}))
            self.assertEqual(h["retry-after"],"2")
            self.assertEqual(len(p.snapshot()),1)
            clock.now=12.0
            self.assertEqual(get()[0],200)
            self.assertEqual(len(p.snapshot()),2)

    def test_07_bounded_network_admission_saturation(self):
        with topology(concurrency=1,upstream_timeout=4) as (g,port,p,s), ThreadPoolExecutor(max_workers=1) as pool:
            p.hold=threading.Event()
            first=pool.submit(request,port,"GET","/v1/catalog/status")
            try:
                self.assertTrue(p.entered.wait(45),"first request did not reach fixture")
                blocked=request(port,"GET","/v1/catalog/status")
                self.assertEqual(blocked[:2],(503,{"error":"saturated"}))
                self.assertEqual(len(p.snapshot()),1)
            finally:
                p.hold.set()
            self.assertEqual(first.result(timeout=10)[0],200)

    def test_08_redirects_are_not_followed(self):
        with topology(cache_ttl=0,stale_ttl=0) as (g,port,p,s), service(FixtureServer(0,"secondary")) as sentinel:
            p.redirect_port=sentinel.server_port
            self.assertEqual(request(port,"GET","/v1/catalog/status")[:2],(503,{"error":"upstream_unavailable"}))
            self.assertFalse(sentinel.snapshot())
            self.assertFalse(s.snapshot())

    def test_09_failed_post_is_not_retried(self):
        with topology() as (g,port,p,s):
            p.failure=True
            ret,body,_=request(port,"POST","/v1/report",{"report":"Sales","qty":5},"editor")
            self.assertEqual((ret,body),(503,{"error":"upstream_outcome_unknown"}))
            self.assertEqual(p.snapshot(),[("POST","/fixture/report",False)])
            self.assertFalse(s.snapshot())
            self.assertEqual(g.audit[-1]["effect_state"],"UNKNOWN")

    def test_10_http_and_json_validation_before_dispatch(self):
        with topology() as (g,port,p,s):
            inputs=[("GET","/v1/catalog?query=no",None,{},400),
                    ("POST","/v1/report",b"x"*8193,{"Content-Type":"application/json"},413),
                    ("POST","/v1/report",b'{"report":"A","qty":1,"qty":2}',{"Content-Type":"application/json"},400),
                    ("POST","/v1/report",b"not-json",{"Content-Type":"text/plain"},415),
                    ("PUT","/v1/catalog",None,{},405)]
            for method,path,data,h,code in inputs:
                self.assertEqual(request(port,method,path,data,"editor",h)[0],code)
            self.assertFalse(p.snapshot() or s.snapshot())

    def test_11_tarl_execution_refusal_stops_transport(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            for name in ("runtime.py","gateway.py","cli.py","routes.thirsty","routes.tarl"):
                shutil.copyfile(runtime.ROOT/name,root/name)
            (root/"routes.tarl").write_text("when true => DENY\n")
            with patch.object(runtime,"ROOT",root), topology() as (g,port,p,s):
                self.assertEqual(request(port,"GET","/v1/catalog")[:2],(503,{"error":"authorization_unavailable"}))
                self.assertFalse(p.snapshot() or s.snapshot())
                self.assertEqual(g.audit[-1]["effect_state"],"NOT_EXECUTED")

    def test_12_launch_validation(self):
        with self.assertRaisesRegex(ValueError,"distinct_loopback"):
            Gateway(8081,8081)
        with tempfile.TemporaryDirectory() as temp:
            target=Path(temp,"credentials")
            target.write_bytes(canonical(TOKENS))
            target.chmod(0o644)
            with self.assertRaisesRegex(ValueError,"private_regular"):
                token_file(target)
            target.chmod(0o600)
            self.assertEqual(token_file(target),TOKENS)
            link=Path(temp,"alias")
            link.symlink_to(target)
            with self.assertRaisesRegex(ValueError,"file_unavailable"):
                token_file(link)


if __name__=="__main__":
    unittest.main(verbosity=2)
