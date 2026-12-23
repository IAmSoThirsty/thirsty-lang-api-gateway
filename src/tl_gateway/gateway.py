"""Fixed loopback HTTP transport, admission, and failure handling."""
from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import re
import socket
import threading
import time
from uuid import uuid4

from .runtime import CAP, RESPONSE_CAP, InputError, GateUnavailable, Native, canonical, facts, parse, path_segments, sha

TOKEN = re.compile(r"[A-Za-z0-9._-]{16,128}\Z",re.ASCII)
ALLOWED_LENGTH = re.compile(r"(?:0|[1-9][0-9]{0,4})\Z",re.ASCII)
SAFE_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._:-]{0,95}\Z",re.ASCII)
ROUTES = {"catalog_list":"/fixture/catalog", "catalog_status":"/fixture/status",
          "catalog_item":"/fixture/items/", "post_report":"/fixture/report"}


class ResponseError(Exception):
    def __init__(self,status,code):
        self.status=status
        self.code=code


class BackendError(Exception):
    pass


class Circuit:
    """Thread-safe CLOSED → OPEN → single HALF-OPEN permitted request."""
    def __init__(self,threshold,delay):
        self.threshold=threshold
        self.delay=delay
        self.lock=threading.Lock()
        self.failures=0
        self.open_until=None
        self.probing=False
        self.generation=0

    def admission(self,now):
        with self.lock:
            if self.open_until is None:
                return self.generation
            if now<self.open_until or self.probing:
                return None
            self.probing=True
            return self.generation

    def finish(self,ticket,now,good):
        with self.lock:
            if ticket!=self.generation:
                return
            if good:
                self.failures=0
                if self.open_until is not None:
                    self.generation+=1
                self.probing=False
                self.open_until=None
                return
            self.failures+=1
            if self.failures>=self.threshold or self.probing:
                self.open_until=now+self.delay
                self.generation+=1
                self.probing=False


@dataclass
class Endpoint:
    name: str
    port: int
    circuit: Circuit=field(repr=False)


class Rate:
    def __init__(self,limit,window):
        self.limit=limit
        self.window=window
        self.values=OrderedDict()
        self.lock=threading.Lock()

    def take(self,key,now):
        with self.lock:
            start,count=self.values.get(key,(now,0))
            if now-start>=self.window:
                start,count=now,0
            if count>=self.limit:
                return False,max(1,int(start+self.window-now+0.999))
            self.values[key]=(start,count+1)
            self.values.move_to_end(key)
            if len(self.values)>64:
                self.values.popitem(last=False)
            return True,0


class ReadCache:
    def __init__(self,ttl,stale):
        self.ttl=ttl
        self.stale=stale
        self.lock=threading.Lock()
        self.data=OrderedDict()

    def lookup(self,key,now):
        with self.lock:
            hit=self.data.get(key)
            if hit is None:
                return None,None
            value,created=hit
            if now>=created+self.ttl+self.stale:
                del self.data[key]
                return None,None
            self.data.move_to_end(key)
            return value, "hit" if now<created+self.ttl else "stale"

    def remember(self,key,value,now):
        with self.lock:
            self.data[key]=(value,now)
            self.data.move_to_end(key)
            if len(self.data)>32:
                self.data.popitem(last=False)


class Gateway:
    def __init__(self,primary,secondary,*,tokens=None,rate=60,window=60.0,cache_ttl=2.0,stale_ttl=15.0,
                 failures=2,cooldown=2.0,upstream_timeout=1.0,runtime="thirsty",clock=time.monotonic):
        if any(type(x) is not int or not 1<=x<=65535 for x in (primary,secondary)) or primary==secondary:
            raise ValueError("two_distinct_loopback_ports_required")
        if (type(rate) is not int or not 1<=rate<=1000 or not .1<=window<=600
                or not 0<=cache_ttl<=60 or not 0<=stale_ttl<=300
                or type(failures) is not int or not 1<=failures<=10
                or not .01<=cooldown<=120 or not .1<=upstream_timeout<=5):
            raise ValueError("invalid_limits")
        tokens={} if tokens is None else tokens
        if (not isinstance(tokens,dict) or not tokens.keys()<={"reader","editor"}
                or any(not isinstance(t,str) or not TOKEN.fullmatch(t) for t in tokens.values())
                or len(tokens)!=len(set(tokens.values()))):
            raise ValueError("invalid_local_grants")
        self.tokens=dict(tokens)
        self.gate=Native(runtime)
        self.clock=clock
        self.timeout=upstream_timeout
        self.ends=(Endpoint("primary",primary,Circuit(failures,cooldown)),
                   Endpoint("secondary",secondary,Circuit(failures,cooldown)))
        self.rate=Rate(rate,window)
        self.cache=ReadCache(cache_ttl,stale_ttl)
        self.guard=threading.Lock()
        self.sequence=0
        self.audit=deque(maxlen=128)

    def role(self,authorization):
        if authorization is None:
            return "anonymous"
        scheme,space,credential=authorization.partition(" ")
        if not space or scheme!="Bearer" or not TOKEN.fullmatch(credential):
            raise ResponseError(401,"credential_invalid")
        matched=None
        for role,token in self.tokens.items():
            if hmac.compare_digest(token,credential):
                matched=role
        if matched is None:
            raise ResponseError(401,"credential_invalid")
        return matched

    def registration(self):
        return {"schema":"HAP-1","adapter_id":"tl-gateway","adapter_version":"0.1.0",
                "host_profile":"linux-loopback-http","owner":"Thirsty's Projects LLC",
                "adapter_sha256":self.gate.adapter_sha,"declared_capabilities":[
                {"capability_id":"gateway."+action,"action":action,
                 "resource_selector":"gateway://loopback/"+action,
                 "input_schema_ref":"contracts/gateway.md#requests",
                 "output_schema_ref":"contracts/gateway.md#responses",
                 "max_bytes":CAP,"timeout_ms":52000,"effect_class":"write" if action=="post_report" else "read"}
                 for action in (*ROUTES,"route")]}

    def _receipt(self,request_id,action,role,data,allow,reason,effect):
        receipt={"schema":"HAP-1","request_id":request_id,"adapter_id":"tl-gateway",
                 "capability_id":"gateway."+action,"action":action,"canonical_resource":"gateway://loopback/"+action,
                 "authority_ref":"gateway:"+role,"adapter_sha256":self.gate.adapter_sha,
                 "policy_sha256":self.gate.policy_sha,"input_sha256":sha(canonical(data)),
                 "verdict":"ALLOW" if allow else "DENY","reason_code":reason,
                 "decided_at_utc":datetime.now(timezone.utc).isoformat(),"effect_state":effect,"audit_ref":None}
        with self.guard:
            self.audit.append(receipt)

    def _endpoints(self,action):
        if action in {"catalog_status","post_report"}:
            return self.ends[:1]
        with self.guard:
            idx=self.sequence%2
            self.sequence+=1
        return self.ends[idx:]+self.ends[:idx]

    def _exchange(self,endpoint,action,leaf,upstream_body):
        conn=http.client.HTTPConnection("127.0.0.1",endpoint.port,timeout=self.timeout)
        try:
            body = canonical(upstream_body) if upstream_body is not None else None
            route = ROUTES[action]+(leaf if action=="catalog_item" else "")
            headers={"Accept":"application/json","Connection":"close"}
            if body is not None:
                headers["Content-Type"]="application/json"
            conn.request("POST" if body is not None else "GET",route,body=body,headers=headers)
            r=conn.getresponse()
            # Explicitly consume no redirects, backend errors, or streaming/chunked content.
            lengths=[v.strip() for n,v in r.getheaders() if n.lower()=="content-length"]
            if (r.status!=200 or r.getheader("Content-Type")!="application/json"
                    or r.getheader("Transfer-Encoding") is not None or len(lengths)!=1
                    or not ALLOWED_LENGTH.fullmatch(lengths[0]) or not 1<=int(lengths[0])<=RESPONSE_CAP):
                raise BackendError
            data=r.read(int(lengths[0])+1)
            if len(data)!=int(lengths[0]):
                raise BackendError
            payload=parse(data)
            if not isinstance(payload,dict) or payload.get("service")!=endpoint.name:
                raise BackendError
            if action=="post_report":
                if (payload.keys()!={"service","label","units"}
                        or payload["label"]!=upstream_body["label"] or payload["units"]!=upstream_body["units"]
                        or type(payload["units"]) is not int):
                    raise BackendError
            elif (payload.keys()!={"service","label"} or not isinstance(payload["label"],str)
                    or not SAFE_LABEL.fullmatch(payload["label"])):
                raise BackendError
            return payload
        except (OSError,http.client.HTTPException,InputError) as exc:
            raise BackendError from exc
        finally:
            conn.close()

    def _transport(self,action,leaf,body):
        tried=False
        for endpoint in self._endpoints(action):
            ticket=endpoint.circuit.admission(self.clock())
            if ticket is None:
                continue
            tried=True
            try:
                value=self._exchange(endpoint,action,leaf,body)
            except BackendError:
                endpoint.circuit.finish(ticket,self.clock(),False)
                continue
            endpoint.circuit.finish(ticket,self.clock(),True)
            return value,True
        return None,tried

    def route(self,request_id,method,target,authorization,body,client):
        segments=path_segments(target)
        role=self.role(authorization)
        data=facts(method,segments,role,body)
        try:
            d=self.gate.decide(data)
        except GateUnavailable as exc:
            self._receipt(request_id,"route",role,data,False,"authorization_unavailable","NOT_EXECUTED")
            raise ResponseError(503,"authorization_unavailable") from exc
        if d["action"]=="deny":
            self._receipt(request_id,"route",role,data,False,d["reason"],"NOT_EXECUTED")
            raise ResponseError(d["status"],d["reason"])
        action=d["action"]
        allowed,again=self.rate.take((client,role,action),self.clock())
        if not allowed:
            self._receipt(request_id,action,role,data,False,"rate_limited","NOT_EXECUTED")
            return 429,{"error":"rate_limited"},{"Retry-After":str(again)}
        key=(action,d["view"],data["leaf"])
        is_read=action!="post_report"
        cached,classification=self.cache.lookup(key,self.clock()) if is_read else (None,None)
        if classification=="hit":
            self._receipt(request_id,action,role,data,True,"fresh_cache","COMMITTED")
            return 200,cached,{"X-Cache":"hit"}
        output,tried=self._transport(action,data["leaf"],d.get("upstream_body"))
        if output is None:
            # Recheck the stale deadline after bounded upstream attempts.
            cached,classification=self.cache.lookup(key,self.clock()) if is_read else (None,None)
            if classification in {"stale","hit"}:
                self._receipt(request_id,action,role,data,True,"fallback_cache","COMMITTED")
                return 200,cached,{"X-Cache":"stale" if classification=="stale" else "hit"}
            reason="upstream_outcome_unknown" if tried and not is_read else "upstream_unavailable"
            effect="UNKNOWN" if tried and not is_read else "FAILED"
            self._receipt(request_id,action,role,data,True,reason,effect)
            raise ResponseError(503,reason)
        if action=="post_report":
            rendered={"version":"v1","report":{"label":output["label"],"units":output["units"]},"source":output["service"]}
        elif d["view"]=="v2":
            rendered={"api_version":2,"item":{"display":output["label"]},"handled_by":output["service"]}
        else:
            rendered={"version":"v1","label":output["label"],"source":output["service"]}
        if is_read:
            self.cache.remember(key,rendered,self.clock())
        self._receipt(request_id,action,role,data,True,"authorized_dispatch","COMMITTED")
        return 200,rendered,{"X-Cache":"miss"} if is_read else {}


SATURATED=b"HTTP/1.0 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{\"error\":\"saturated\"}"


class Server(ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=True
    request_queue_size=32

    def __init__(self,port,gateway,concurrency=8):
        if (type(concurrency) is not int or not 1<=concurrency<=32
                or type(port) is not int or not 0<=port<=65535):
            raise ValueError("invalid_listener")
        if port and any(port==e.port for e in gateway.ends):
            raise ValueError("listener_must_not_be_an_upstream")
        self.gateway=gateway
        self.admission=threading.BoundedSemaphore(concurrency)
        super().__init__(("127.0.0.1",port),Handler)

    def process_request(self,request,client_address):
        if not self.admission.acquire(blocking=False):
            try:
                request.settimeout(.2)
                request.sendall(SATURATED)
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request,client_address)
        except Exception:
            self.admission.release()
            raise

    def process_request_thread(self,request,client_address):
        try:
            return super().process_request_thread(request,client_address)
        finally:
            self.admission.release()


class Handler(BaseHTTPRequestHandler):
    server_version="tl-gateway"
    sys_version=""
    protocol_version="HTTP/1.0"

    def setup(self):
        self.request.settimeout(2.0)
        super().setup()

    def log_message(self,*args):
        pass

    def _body(self):
        lengths=self.headers.get_all("Content-Length",[])
        if self.headers.get("Transfer-Encoding") is not None or len(lengths)>1:
            raise ResponseError(400,"invalid_framing")
        if not lengths:
            if self.command=="POST":
                raise ResponseError(411,"length_required")
            return None
        count=lengths[0].strip()
        if not ALLOWED_LENGTH.fullmatch(count):
            raise ResponseError(400,"invalid_length")
        size=int(count)
        if size>CAP:
            raise ResponseError(413,"body_too_large")
        if self.command!="POST":
            if size:
                raise ResponseError(400,"unexpected_body")
            return None
        if self.headers.get("Content-Type")!="application/json":
            raise ResponseError(415,"json_required")
        raw=self.rfile.read(size)
        if len(raw)!=size:
            raise ResponseError(400,"partial_body")
        return parse(raw)

    def _respond(self,status,value,rid,headers=()):
        payload=canonical(value)
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(payload)))
        self.send_header("Cache-Control","no-store")
        self.send_header("Connection","close")
        self.send_header("X-Request-ID",rid)
        for name,value in headers:
            self.send_header(name,value)
        self.end_headers()
        self.close_connection=True
        if self.command!="HEAD":
            self.wfile.write(payload)

    def _serve(self):
        rid=uuid4().hex
        try:
            body=self._body()
            auth=self.headers.get_all("Authorization",[])
            if len(auth)>1:
                raise ResponseError(400,"duplicate_authorization")
            status,value,headers=self.server.gateway.route(rid,self.command,self.path,auth[0] if auth else None,
                                                           body,self.client_address[0])
        except InputError as exc:
            status,value,headers=400,{"error":str(exc)},{}
        except ResponseError as exc:
            status,value,headers=exc.status,{"error":exc.code},{}
        except (TimeoutError,socket.timeout):
            status,value,headers=408,{"error":"request_timeout"},{}
        try:
            self._respond(status,value,rid,headers.items())
        except OSError:
            pass

    do_GET=_serve
    do_POST=_serve
    do_PUT=_serve
    do_DELETE=_serve
    do_PATCH=_serve
    do_OPTIONS=_serve
    do_HEAD=_serve
