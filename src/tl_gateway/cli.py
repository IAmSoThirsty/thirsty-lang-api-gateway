"""Launch an authorized pair of fixture upstreams on numeric IPv4 loopback."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import stat
import sys

from .gateway import Gateway, Server
from .runtime import GateUnavailable, parse, canonical


def token_file(path):
    if path is None:
        return None
    # Operator files may contain local credentials; do not read links, devices or public files.
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as h:
            mode=os.fstat(h.fileno()).st_mode
            if not stat.S_ISREG(mode) or mode & 0o077:
                raise ValueError("token_file_not_private_regular_file")
            data=h.read(1025)
            if len(data)>1024:
                raise ValueError("token_file_too_large")
            parsed=parse(data)
            if not isinstance(parsed,dict):
                raise ValueError("invalid_local_grants")
            return parsed
    except OSError as exc:
        raise ValueError("token_file_unavailable") from exc


def main(argv=None):
    p=argparse.ArgumentParser(prog="tl-gateway",description="Governed loopback API gateway.")
    p.add_argument("command",choices=("serve","registration"))
    p.add_argument("--primary-port",type=int,required=True)
    p.add_argument("--secondary-port",type=int,required=True)
    p.add_argument("--listen-port",type=int,default=8080)
    p.add_argument("--token-file",type=Path)
    p.add_argument("--rate",type=int,default=60)
    p.add_argument("--window",type=float,default=60)
    p.add_argument("--concurrency",type=int,default=8)
    p.add_argument("--runtime",default="thirsty",help="Trusted Thirsty-Lang 0.9.25 executable.")
    a=p.parse_args(argv)
    try:
        gateway=Gateway(a.primary_port,a.secondary_port,tokens=token_file(a.token_file),rate=a.rate,window=a.window,
                        runtime=a.runtime)
        if a.command=="registration":
            sys.stdout.buffer.write(canonical(gateway.registration())+b"\n")
            return 0
        with Server(a.listen_port,gateway,a.concurrency) as server:
            print(f"tl-gateway listening on 127.0.0.1:{server.server_port}",flush=True)
            server.serve_forever(poll_interval=.1)
    except (ValueError,GateUnavailable) as exc:
        print(str(exc),file=sys.stderr)
        return 2
    except OSError:
        print("listener_unavailable",file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0
    return 0


if __name__=="__main__":
    raise SystemExit(main())
