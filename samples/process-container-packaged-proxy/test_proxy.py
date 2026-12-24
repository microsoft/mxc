#!/usr/bin/env python3
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from mock_model import MockModel, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parent
PROXY = Path(os.environ.get(
    "MXC_SAMPLE_PROXY",
    str(ROOT / "Proxy" / "bin" / "Debug" / "net10.0" / "MxcModelProxy.dll"),
))
PROXY_COMMAND = ["dotnet", str(PROXY)] if PROXY.suffix.lower() == ".dll" else [str(PROXY)]


def request(proxy_port, method, target, host, body=None):
    connection = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
    try:
        connection.request(method, target, body=body, headers={"Host": host})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def main():
    if not PROXY.is_file():
        raise RuntimeError(f"Build the proxy first: missing {PROXY}")
    for args in (
        ["--unknown", "18081"],
        ["--model-port", "0"],
        ["--proxy-port", "18080", "--proxy-port", "18081"],
        ["--proxy-port", "18080", "--model-port", "18080"],
    ):
        result = subprocess.run(
            [*PROXY_COMMAND, *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        assert result.returncode != 0, args
    model = ThreadingHTTPServer(("127.0.0.1", 0), MockModel)
    model.stream_gate = threading.Event()
    model_port = model.server_address[1]
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        proxy_port = reservation.getsockname()[1]
    thread = threading.Thread(target=model.serve_forever, daemon=True)
    thread.start()
    model_running = True
    proxy = subprocess.Popen(
        [*PROXY_COMMAND, "--proxy-port", str(proxy_port), "--model-port", str(model_port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 15
        while True:
            if proxy.poll() is not None:
                raise RuntimeError(f"Proxy exited before becoming ready: {proxy.returncode}")
            try:
                with socket.create_connection(("127.0.0.1", proxy_port), timeout=0.2):
                    break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Proxy did not start")
                time.sleep(0.1)

        authority = f"model.mxc.invalid:{model_port}"
        status, body = request(proxy_port, "GET", f"http://{authority}/v1/models", authority)
        assert status == 200 and json.loads(body)["data"][0]["id"] == "mock-model"
        payload = json.dumps({"model": "mock-model", "messages": []})
        status, body = request(proxy_port, "POST", f"http://{authority}/v1/chat/completions", authority, payload)
        assert status == 200 and json.loads(body)["choices"][0]["message"]["content"] == "mock response"
        status, _ = request(proxy_port, "GET", f"http://{authority}/redirect", authority)
        assert status == 302, status

        connection = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
        try:
            connection.request(
                "POST", f"http://{authority}/v1/chat/completions",
                body=json.dumps({"stream": True}), headers={"Host": authority},
            )
            response = connection.getresponse()
            assert response.status == 200
            assert response.readline() == b"data: first\n"
            model.stream_gate.set()
            assert response.readline() == b"\n"
            assert response.readline() == b"data: second\n"
        finally:
            model.stream_gate.set()
            connection.close()

        for target, host in (
            (f"http://elsewhere.invalid:{model_port}/", f"elsewhere.invalid:{model_port}"),
            (f"http://{authority}/", "elsewhere.invalid:80"),
            (f"http://model.mxc.invalid:{model_port - 1}/", f"model.mxc.invalid:{model_port - 1}"),
            (f"http://user@{authority}/", authority),
            (f"https://{authority}/", authority),
            ("/v1/models", authority),
        ):
            status, _ = request(proxy_port, "GET", target, host)
            assert status in (400, 403), (target, status)
        status, _ = request(proxy_port, "CONNECT", authority, authority)
        assert status in (400, 403, 405), status
        model.shutdown()
        model.server_close()
        thread.join(timeout=10)
        model_running = False
        status, _ = request(proxy_port, "GET", f"http://{authority}/v1/models", authority)
        assert status == 502, status
        print("Restricted proxy forwarding and denial checks passed.")
    finally:
        model.stream_gate.set()
        proxy.terminate()
        proxy.wait(timeout=10)
        if model_running:
            model.shutdown()
            model.server_close()
            thread.join(timeout=10)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"Proxy test failed: {error}", file=sys.stderr)
        raise
