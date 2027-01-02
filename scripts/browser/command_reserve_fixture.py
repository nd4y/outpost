#!/usr/bin/env python3
"""Hold three real report responses on the client side of a synthetic mTLS service."""
import json
import os
from pathlib import Path
import sys
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import management_socket as web


def main():
    directory = Path(sys.argv[1])
    meta = json.loads((directory / "ready.json").read_bytes())
    client = web.Management(meta["url"], directory / "private")
    report = "/api/v1/tenants/{tenant}/nodes/{node}/domains/{domain}/report".format(**meta)
    hold, release = threading.Event(), threading.Event()

    class Observed:
        @staticmethod
        def request(method, path, body=b""):
            response = client.request(method, path, body)
            if method == "GET" and path == report and hold.is_set() and response[0] == 200:
                print("held", flush=True)
                web.require(release.wait(30))
            return response

    root = directory / "web"
    root.mkdir(mode=0o700)
    with web.listener(root, concurrent=True) as server:
        server.inbox, server.management = None, Observed()
        server.host = "127.0.0.1:" + str(int(sys.argv[2]))
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            print("ready", flush=True)
            for line in sys.stdin:
                if line == "hold\n":
                    hold.set()
                    print("armed", flush=True)
                elif line == "release\n":
                    hold.clear()
                    release.set()
                    print("released", flush=True)
                else:
                    web.require(False)
        finally:
            release.set()
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    os.umask(0o077)
    main()
