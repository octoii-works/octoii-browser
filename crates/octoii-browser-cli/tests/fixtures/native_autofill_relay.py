"""Seed a synthetic address through Chromium's private pipe for the CLI test."""
import json
import os
import selectors
import sys

args = sys.argv[1:]
browser_in, relay_out = os.pipe()
relay_in, browser_out = os.pipe()
pid = os.posix_spawn(
    BROWSER, [BROWSER, *args], os.environ,
    file_actions=[(os.POSIX_SPAWN_DUP2, browser_in, 3), (os.POSIX_SPAWN_DUP2, browser_out, 4)],
)
os.close(browser_in)
os.close(browser_out)

HOST_READ, HOST_WRITE = 3, 4
INTERNAL_ID = 1_000_000_000
selector = selectors.DefaultSelector()
selector.register(HOST_READ, selectors.EVENT_READ)
selector.register(relay_in, selectors.EVENT_READ)
buffers = {HOST_READ: bytearray(), relay_in: bytearray()}
held = None
phase = None
polls = 0
seeded = False


def write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def send(method, params):
    request = {"id": INTERNAL_ID, "sessionId": held[1]["sessionId"], "method": method, "params": params}
    write_all(relay_out, json.dumps(request).encode() + b"\0")


def advance(message):
    global phase, held, polls, seeded
    if "error" in message:
        raise RuntimeError("Chromium rejected the synthetic autofill fixture command")
    result = message.get("result", {})
    if phase == "enable":
        phase = "root"
        send("DOM.getDocument", {"depth": 0})
    elif phase == "root":
        phase = "query"
        send("DOM.querySelector", {"nodeId": result["root"]["nodeId"], "selector": "#street-address"})
    elif phase == "query":
        phase = "describe"
        send("DOM.describeNode", {"nodeId": result["nodeId"]})
    elif phase == "describe":
        phase = "trigger"
        fields = [
            ("ADDRESS_HOME_LINE1", "271 Fixture Street"),
            ("ADDRESS_HOME_CITY", "New York"),
            ("ADDRESS_HOME_STATE", "NY"),
            ("ADDRESS_HOME_ZIP", "10001"),
            ("ADDRESS_HOME_COUNTRY", "US"),
        ]
        send("Autofill.trigger", {
            "fieldId": result["node"]["backendNodeId"],
            "address": {"fields": [{"name": key, "value": value} for key, value in fields]},
        })
    elif phase == "trigger" or phase == "poll":
        if phase == "poll" and result.get("result", {}).get("value"):
            write_all(relay_out, held[0])
            held = None
            seeded = True
            return
        polls += 1
        if polls > 20:
            raise RuntimeError("Chromium did not mark the synthetic address as autofilled")
        phase = "poll"
        send("Runtime.evaluate", {
            "contextId": held[1]["params"]["executionContextId"],
            "expression": "document.querySelector('#street-address').matches(':autofill')",
            "returnByValue": True,
        })


def forward(fd, packet):
    global phase, held
    message = json.loads(packet)
    if fd == relay_in:
        if held is not None and message.get("id") == INTERNAL_ID:
            advance(message)
        else:
            write_all(HOST_WRITE, packet + b"\0")
        return
    params = message.get("params", {})
    if not seeded and held is None and params.get("objectGroup") == "octoii-forms":
        held = (packet + b"\0", message)
        phase = "enable"
        send("Autofill.enable", {})
    else:
        write_all(relay_out, packet + b"\0")


try:
    running = True
    while running:
        for key, _ in selector.select():
            fd = key.fd
            data = os.read(fd, 65536)
            if not data:
                running = False
                break
            pending = buffers[fd]
            pending.extend(data)
            while (boundary := pending.find(b"\0")) >= 0:
                packet = bytes(pending[:boundary])
                del pending[:boundary + 1]
                forward(fd, packet)
finally:
    os.close(relay_out)
    os.close(relay_in)
    os.waitpid(pid, 0)
