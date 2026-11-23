#!/usr/bin/python3 -I
"""Live MOIRÉ scenario inside the Tails replica (see README.md).

Runs as root (to play failures of onion-grater and Tor); every moire-bridge
runs as amnesia, attaching to Tails' Tor through the real onion-grater on
127.0.0.1:951 with the profile installed by setup-tails-onion-grater.sh.
"""

import json
import os
import queue
import re
import secrets
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

PKG, LOGS = sys.argv[1], sys.argv[2]
BRIDGE = os.path.join(PKG, "app", "moire-bridge")
AMNESIA = ["setpriv", "--reuid=1000", "--regid=1000", "--init-groups", "--"]
RESULTS = []


def log(msg):
    line = time.strftime("%H:%M:%S ") + msg
    print(line, flush=True)
    with open(os.path.join(LOGS, "driver.log"), "a") as fh:
        fh.write(line + "\n")


def record(name, ok, detail=""):
    RESULTS.append({"check": name, "ok": bool(ok), "detail": detail})
    log(("PASS " if ok else "FAIL ") + name + (" — " + detail if detail else ""))
    return ok


def wait_for(predicate, timeout, interval=2.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return None


class Bridge:
    def __init__(self, name):
        self.name = name
        self.data = f"/home/amnesia/Persistent/moire-data-{name}"
        env = {
            "HOME": "/home/amnesia",
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "MOIRE_DATA_DIR": self.data,
        }
        self.stderr = open(os.path.join(LOGS, f"bridge-{name}.stderr"), "w")
        self.proc = subprocess.Popen(
            AMNESIA + [BRIDGE], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=self.stderr, env=env, cwd="/home/amnesia",
        )
        self.responses = {}
        self.cond = threading.Condition()
        self.events = []
        self.next_id = 0
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for raw in self.proc.stdout:
            try:
                item = json.loads(raw)
            except ValueError:
                continue
            with self.cond:
                if "event" in item:
                    item["_t"] = time.time()
                    self.events.append(item)
                    with open(os.path.join(LOGS, f"events-{self.name}.jsonl"), "a") as fh:
                        fh.write(json.dumps({k: v for k, v in item.items() if k != "_t"} | {"t": time.strftime("%H:%M:%S")}) + "\n")
                else:
                    self.responses[item.get("id")] = item
                self.cond.notify_all()
        with self.cond:
            self.cond.notify_all()

    def alive(self):
        return self.proc.poll() is None

    def request(self, operation, timeout=180, **fields):
        with self.cond:
            self.next_id += 1
            rid = f"{self.name}-{self.next_id}"
        line = json.dumps({"id": rid, "operation": operation, **fields}) + "\n"
        self.proc.stdin.write(line.encode())
        self.proc.stdin.flush()
        deadline = time.time() + timeout
        with self.cond:
            while rid not in self.responses:
                remaining = deadline - time.time()
                if remaining <= 0 or not self.alive():
                    raise RuntimeError(f"{self.name}: no response to {operation}")
                self.cond.wait(min(remaining, 1.0))
            return self.responses.pop(rid)

    def ok(self, operation, **fields):
        response = self.request(operation, **fields)
        if not response.get("ok"):
            raise RuntimeError(f"{self.name}: {operation} failed: {response.get('error')}")
        return response

    def contact(self, cid):
        for c in self.ok("list_contacts")["contacts"]:
            if c["conversation_id"] == cid:
                return c
        return None

    def messages(self, cid):
        return self.ok("list_messages", conversation_id=cid)["messages"]

    def has_event(self, kind, state, since):
        with self.cond:
            return any(e.get("event") == kind and e.get("state") == state and e["_t"] >= since for e in self.events)

    def stop(self):
        if self.alive():
            try:
                self.proc.stdin.close()
                self.proc.wait(30)
            except Exception:
                self.proc.kill()
        self.stderr.close()


def open_profile(bridge, password):
    profile_id = bridge.ok("create_profile", name=bridge.name.capitalize(), password=password)["profile_id"]
    bridge.ok("load_profiles", password=password)
    bridge.ok("open_profile", profile_id=profile_id)
    return profile_id


def socks_probe(onion, timeout=120):
    """As amnesia, connect to onion:9878 through Tails' SOCKS port 9050.
    Returns the SOCKS5 reply code (0 = connected)."""
    if not onion.endswith(".onion"):
        onion += ".onion"  # MOIRÉ reports bare v3 service IDs
    script = (
        "import socket,struct,sys\n"
        "s=socket.create_connection(('127.0.0.1',9050),timeout=%d)\n"
        "s.sendall(b'\\x05\\x01\\x00');assert s.recv(2)==b'\\x05\\x00'\n"
        "h=sys.argv[1].encode()\n"
        "s.sendall(b'\\x05\\x01\\x00\\x03'+bytes([len(h)])+h+struct.pack('>H',9878))\n"
        "r=s.recv(10);print(r[1])\n" % timeout
    )
    out = subprocess.run(AMNESIA + ["python3", "-I", "-c", script, onion],
                         capture_output=True, text=True, timeout=timeout + 30)
    try:
        return int(out.stdout.strip())
    except ValueError:
        return -1


def kill_onion_grater():
    subprocess.run(["pkill", "-KILL", "-f", "/usr/local/lib/onion-grater"])


def start_onion_grater():
    subprocess.run(["bash", "-c", "start_onion_grater"], check=True)


def kill_tor():
    with open("/run/replica/tor.pid") as fh:
        pid = int(fh.read())
    os.kill(pid, signal.SIGKILL)
    wait_for(lambda: subprocess.run(["pgrep", "-x", "tor"], capture_output=True).returncode != 0, 30, 0.5)


def start_tor():
    subprocess.run(["bash", "-c", "start_tor"], check=True)
    wait_for(lambda: "Bootstrapped 100" in open(os.path.join(LOGS, "tor.log")).read(), 300)


def bodies(messages):
    return [m["body"] for m in messages]


def scenario():
    bridges = []
    try:
        # 1. Two instances attach to Tails' Tor through onion-grater (951).
        alice, bob = Bridge("alice"), Bridge("bob")
        bridges += [alice, bob]
        password = "replica-" + secrets.token_hex(8)
        open_profile(alice, password)
        open_profile(bob, password)
        record("A1 two moire-bridge instances start in Tails system-Tor mode (onion-grater 951)",
               alice.alive() and bob.alive())

        # 2. Invitation -> ADD_ONION -> handshake -> Key Mesh -> safety number.
        invited = alice.ok("create_invitation", label="Bob")
        cid_a, invitation = invited["conversation_id"], invited["invitation"]
        cid_b = bob.ok("accept_invitation", invitation=invitation, label="Alice")["conversation_id"]
        t0 = time.time()
        ready = wait_for(lambda: (alice.contact(cid_a) or {}).get("ready") and (bob.contact(cid_b) or {}).get("ready"),
                         timeout=1500, interval=10)
        ca, cb = alice.contact(cid_a), bob.contact(cid_b)
        record("A2 invitation handshake completes over live Tor", ready,
               f"{time.time() - t0:.0f}s, states {ca.get('state')}/{cb.get('state')}")
        record("A3 safety numbers match on both sides",
               ca.get("safety_number") and ca.get("safety_number") == cb.get("safety_number"),
               ca.get("safety_number", ""))
        record("A3b each side sees the other's dedicated onion address",
               ca.get("address") == cb.get("own_address") and cb.get("address") == ca.get("own_address"))
        if not ready:
            return

        # 3. Bidirectional and simultaneous messages.
        sent_a = [f"alice->bob {i} {secrets.token_hex(4)}" for i in range(5)]
        sent_b = [f"bob->alice {i} {secrets.token_hex(4)}" for i in range(5)]
        threads = [threading.Thread(target=lambda: [alice.ok("send_message", conversation_id=cid_a, message=m) for m in sent_a]),
                   threading.Thread(target=lambda: [bob.ok("send_message", conversation_id=cid_b, message=m) for m in sent_b])]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        got = wait_for(lambda: set(sent_a) <= set(bodies(bob.messages(cid_b))) and set(sent_b) <= set(bodies(alice.messages(cid_a))),
                       timeout=600, interval=5)
        record("A4 10 simultaneous messages delivered both ways", got)
        order_b = [b for b in bodies(bob.messages(cid_b)) if b in sent_a]
        record("A4b messages arrive in send order", order_b == sent_a, str(order_b))

        # 4. Expiring message disappears on both sides.
        expiring = "expires-30s " + secrets.token_hex(4)
        alice.ok("send_message", conversation_id=cid_a, message=expiring, expires_in_seconds=30)
        arrived = wait_for(lambda: expiring in bodies(bob.messages(cid_b)), 300, 3)
        gone = wait_for(lambda: expiring not in bodies(bob.messages(cid_b)) and expiring not in bodies(alice.messages(cid_a)),
                        120, 3)
        record("A5 30 s expiring message is delivered then erased on both sides", arrived and gone)

        # 5. Mallory replays the consumed invitation.
        mallory = Bridge("mallory")
        bridges.append(mallory)
        open_profile(mallory, password + "-m")
        try:
            cid_m = mallory.ok("accept_invitation", invitation=invitation, label="Alice")["conversation_id"]
        except RuntimeError as err:
            cid_m = None
            log(f"mallory accept rejected locally: {err}")
        time.sleep(240)
        contacts_a = alice.ok("list_contacts")["contacts"]
        mallory_ready = cid_m is not None and (mallory.contact(cid_m) or {}).get("ready")
        record("A6 replayed invitation (Mallory) is refused; Alice still has exactly one contact",
               not mallory_ready and len(contacts_a) == 1, f"alice contacts={len(contacts_a)}")
        probe = "after-mallory " + secrets.token_hex(4)
        alice.ok("send_message", conversation_id=cid_a, message=probe)
        record("A6b Alice <-> Bob unaffected by Mallory",
               wait_for(lambda: probe in bodies(bob.messages(cid_b)), 300, 5) and alice.alive() and bob.alive())

        # 6. Kill-switch: onion-grater (control port 951) dies during the chat.
        t_kill = time.time()
        kill_onion_grater()
        offline = wait_for(lambda: alice.has_event("tor_status", "offline", t_kill), 120, 2)
        record("A7 onion-grater killed: bridges report Tor offline (fail-closed)", offline)
        queued = "queued-while-951-down " + secrets.token_hex(4)
        alice.ok("send_message", conversation_id=cid_a, message=queued)
        pending = [m for m in alice.messages(cid_a) if m["body"] == queued]
        record("A7b message sent while the control port is down is queued (pending)",
               pending and pending[0].get("pending"), json.dumps(pending[:1]))
        time.sleep(45)
        start_onion_grater()
        t_back = time.time()
        delivered = wait_for(lambda: queued in bodies(bob.messages(cid_b)), 900, 10)
        record("A7c onion-grater back: queued message delivered automatically",
               delivered, f"{time.time() - t_back:.0f}s after restart")
        record("A7d no crash while the control port was down", alice.alive() and bob.alive())

        # 7. Kill-switch: Tor itself (SOCKS 9050 + control) dies.
        t_kill = time.time()
        kill_tor()
        offline = wait_for(lambda: alice.has_event("tor_status", "offline", t_kill), 120, 2)
        record("A8 Tor killed (SOCKS 9050 gone): bridges report Tor offline", offline)
        queued2 = "queued-while-tor-down " + secrets.token_hex(4)
        alice.ok("send_message", conversation_id=cid_a, message=queued2)
        pending = [m for m in alice.messages(cid_a) if m["body"] == queued2]
        record("A8b message sent while Tor is down is queued (pending)", pending and pending[0].get("pending"))
        time.sleep(30)
        start_tor()
        t_back = time.time()
        delivered = wait_for(lambda: queued2 in bodies(bob.messages(cid_b)), 1200, 10)
        record("A8c Tor back: queued message delivered automatically", delivered,
               f"{time.time() - t_back:.0f}s after Tor restart")
        record("A8d no crash while Tor was down", alice.alive() and bob.alive())

        # 8. Burn identity: DEL_ONION through onion-grater kills the address.
        old = alice.contact(cid_a)["own_address"]
        # Right after a Tor restart the re-published descriptor may not be
        # fetchable yet: wait for the baseline, else the burn check is moot.
        replies = []
        before = wait_for(lambda: replies.append(socks_probe(old)) or replies[-1] == 0, 300, 10)
        record("A9 Alice's contact onion is reachable through SOCKS 9050 before burning", before,
               f"SOCKS replies {replies}")
        alice.ok("burn_identity", conversation_id=cid_a)
        time.sleep(5)
        after = socks_probe(old)
        record("A9b after Burn Identity (DEL_ONION) the old onion is unreachable", after != 0, f"SOCKS reply {after}")
        record("A9c bridges still running after burn", alice.alive() and bob.alive())
    finally:
        for bridge in bridges:
            bridge.stop()


def audit():
    with open(os.path.join(LOGS, "onion-grater.log"), errors="replace") as fh:
        og = fh.read()
    sessions = re.findall(r"^(.*moire-bridge.*connected: .*)$", og, re.M)
    record("B1 onion-grater identifies moire-bridge (amnesia) and loads the moire filter",
           sessions and all("user: amnesia" in s and "filter: moire" in s for s in sessions),
           f"{len(sessions)} sessions, e.g. {sessions[0] if sessions else '-'}")
    record("B2 onion-grater never had to use an empty filter for moire-bridge",
           not any("no matching filter" in s for s in sessions))
    filtered = re.findall(r"moire-bridge[^\n]*command filtered: ([^\n]*)", og)
    record("B3 commands filtered by onion-grater for moire-bridge", True,
           ", ".join(sorted(set(f.strip() for f in filtered))) or "none")
    counters = subprocess.run(["iptables", "-L", "OUTPUT", "-v", "-n", "-x"], capture_output=True, text=True).stdout
    nat = subprocess.run(["iptables", "-t", "nat", "-L", "OUTPUT", "-v", "-n", "-x"], capture_output=True, text=True).stdout
    rejected = sum(int(l.split()[0]) for l in counters.splitlines() if "log_reject" in l and "owner UID match 1000" in l)
    redirected = sum(int(l.split()[0]) for l in nat.splitlines() if "REDIRECT" in l and "owner UID match 1000" in l)
    record("B4 no clearnet attempt by amnesia processes (Tails transparent-proxy and reject counters)",
           rejected == 0 and redirected == 0, f"rejected={rejected} redirected={redirected}")
    panics = []
    for name in os.listdir(LOGS):
        if name.startswith("bridge-") and name.endswith(".stderr"):
            text = open(os.path.join(LOGS, name), errors="replace").read()
            if "panic:" in text or "fatal error:" in text:
                panics.append(name)
    record("B5 no Go panic in any bridge", not panics, ", ".join(panics))


def main():
    try:
        scenario()
    except Exception as err:  # noqa: BLE001
        record("scenario aborted", False, repr(err))
    audit()
    with open(os.path.join(LOGS, "report.json"), "w") as fh:
        json.dump(RESULTS, fh, indent=2)
    failed = [r for r in RESULTS if not r["ok"]]
    log(f"{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
