"""Small owned upstream fixture. No outbound connections or remote effects."""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import re
import threading

from .runtime import InputError, canonical, parse

ITEM=re.compile(r"/fixture/items/[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z",re.ASCII)


class FixtureServer(ThreadingHTTPServer):
    daemon_threads=True

    def __init__(self,port,name):
        if name not in {"primary","secondary"} or type(port) is not int or not 0<=port<=65535:
            raise ValueError("invalid_fixture")
        self.name=name
        self.lock=threading.Lock()
        self.calls=[]
        self.failure=False
        self.redirect_port=None
        self.hold=None
        self.entered=threading.Event()
        super().__init__(("127.0.0.1",port),FixtureHandler)

    def snapshot(self):
        with self.lock:
            return self.calls[:]


class FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def setup(self):
        self.request.settimeout(2.0)
        super().setup()

    def send_json(self,status,value,headers=()):
        data=canonical(value)
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(data)))
        for key,val in headers:
            self.send_header(key,val)
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def respond(self):
        srv=self.server
        with srv.lock:
            # Useful fixture evidence only; no raw authentication or arbitrary input retained.
            if len(srv.calls)==256:
                srv.calls.pop(0)
            srv.calls.append((self.command,self.path,self.headers.get("Authorization") is not None))
            bad,hold,redirect=srv.failure,srv.hold,srv.redirect_port
        srv.entered.set()
        if hold is not None:
            hold.wait(4)
        if bad:
            self.send_json(503,{"fixture":"unavailable"})
            return
        if redirect is not None:
            self.send_json(302,{"fixture":"redirect"},[("Location",f"http://127.0.0.1:{redirect}/sentinel")])
            return
        if self.command=="POST" and self.path=="/fixture/report":
            try:
                amt=int(self.headers.get("Content-Length",""))
                if not 1<=amt<=1024:
                    raise ValueError
                r=parse(self.rfile.read(amt))
                if not isinstance(r,dict) or r.keys()!={"label","units"}:
                    raise ValueError
            except (ValueError,InputError):
                self.send_json(400,{"fixture":"invalid_report"})
                return
            self.send_json(200,{"service":srv.name,"label":r["label"],"units":r["units"]})
            return
        if self.command=="GET" and self.path in {"/fixture/catalog","/fixture/status"}:
            resource=self.path.split("/")[-1]
        elif self.command=="GET" and ITEM.fullmatch(self.path):
            resource="item "+self.path.rsplit("/",1)[-1]
        else:
            self.send_json(404,{"fixture":"not_found"})
            return
        self.send_json(200,{"service":srv.name,"label":f"{srv.name} {resource}"})

    do_GET=respond
    do_POST=respond


def main(argv=None):
    p=argparse.ArgumentParser(prog="tl-gateway-fixture",description="Owned static loopback upstream fixture.")
    p.add_argument("--name",choices=("primary","secondary"),required=True)
    p.add_argument("--port",type=int,required=True)
    a=p.parse_args(argv)
    try:
        with FixtureServer(a.port,a.name) as server:
            print(f"{a.name} fixture listening on 127.0.0.1:{server.server_port}",flush=True)
            server.serve_forever(poll_interval=.1)
    except KeyboardInterrupt:
        return 0
    except (ValueError,OSError):
        p.exit(2,"fixture_listener_unavailable\n")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
