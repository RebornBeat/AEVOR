#!/usr/bin/env python3
"""Try a network of four real nodes on this machine: two vanish and come back, then all
four are killed at once. Everything happens in a new temporary folder.

    cargo build -p node -p aevor-cli          # first
    python3 try_network.py                    # about five minutes
"""
import json, os, re, signal, socket, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

PROGRAMS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "target", "debug")
FOLDER = tempfile.mkdtemp(prefix="aevor-try-")
ENV = dict(os.environ, HOME=FOLDER, AEVOR_KEYSTORE_PASSPHRASE="only for this trial", NO_COLOR="1")
START, NAMES, RUNNING = time.time(), ["v1", "v2", "v3", "v4"], {}

def say(*what):
    print(f"[{time.time() - START:4.0f}s]", *what, flush=True)

def aevor(*args):
    done = subprocess.run([os.path.join(PROGRAMS, "aevor"), *map(str, args)], env=ENV, capture_output=True, text=True, timeout=120)
    return done.stdout + done.stderr

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def make_key(name):
    return dict(re.findall(r"(\w+): (\w{64})", aevor("keys", "generate", "--keystore-out", f"{FOLDER}/{name}.json")))

def start(name):
    others = [f"127.0.0.1:{GOSSIP[o]}" for o in NAMES if o != name]
    with open(f"{FOLDER}/{name}.toml", "w") as f:
        f.write(f'''data_dir = "{FOLDER}/{name}"
network = "enterprise"
log_level = "info"
listen_addr = "127.0.0.1:{RPC[name]}"
gossip_addr = "127.0.0.1:{GOSSIP[name]}"
peers = {json.dumps(others)}
genesis_validators = {json.dumps([KEYS[n]["public_key"] + "@simulation" for n in sorted(NAMES)])}
[[genesis_allocations]]
address = "{KEYS["payer"]["address"]}"
amount_nano = 9000000000
[subnet]
subnet_id = "trial"
name = "Trial"
[tee]
permitted_platforms = ["simulation"]
''')
    log = open(f"{FOLDER}/{name}.log", "a")
    command = [os.path.join(PROGRAMS, "aevor-node"), "-c", f"{FOLDER}/{name}.toml", "validator", "--key-file", f"{FOLDER}/{name}.json"]
    RUNNING[name] = subprocess.Popen(command, env=ENV, stdout=log, stderr=subprocess.STDOUT)

def ask(name, *args):
    answer = aevor("-f", "json", "-n", CHAIN, "-e", f"http://127.0.0.1:{RPC[name]}", *args)
    try:
        return json.loads(answer[answer.index("{"):answer.rindex("}") + 1])
    except ValueError:
        return {}

def status(name):
    return ask(name, "status", "node")

def up():
    return [n for n in NAMES if RUNNING[n].poll() is None]

def until(what, reached, seconds):
    end = time.time() + seconds
    while not reached():
        if time.time() > end or not up():
            sys.exit(f"FAILED: {what}. Logs: {FOLDER}")
        time.sleep(1)
    say(what, {n: (status(n).get("height"), status(n).get("validators")) for n in up()})

def stop(names, how):
    for n in names:
        RUNNING[n].send_signal(how)
    for n in names:
        RUNNING[n].wait()

CHAIN = "enterprise"
with ThreadPoolExecutor(4) as pool:
    KEYS = dict(zip(NAMES + ["payer"], pool.map(make_key, NAMES + ["payer"])))
# The first on the list, by key, stays: then exactly half may go on (`29` §1.8).
NAMES.sort(key=lambda n: KEYS[n]["public_key"])
GOSSIP, RPC = {n: free_port() for n in NAMES}, {n: free_port() for n in NAMES}
try:
    for n in NAMES:
        start(n)
    until("running (height, validators)", lambda: status(NAMES[0]).get("height", 0) >= 3, 180)
    CHAIN = str(status(NAMES[0])["chain_id"])

    stop(NAMES[2:], signal.SIGTERM)
    say("two of four are gone")
    until("they are off the list and the others went on", lambda: status(NAMES[0]).get("validators") == 2, 400)
    for n in NAMES[2:]:
        start(n)
    until("they are back", lambda: all(status(n).get("validators") == 4 for n in NAMES), 240)

    to = "11" * 32
    sent = next(filter(None, (ask(n, "transfer", "--to", to, "--amount", 5, "--key-file", f"{FOLDER}/payer.json").get("tx_hash_hex") for n in NAMES)), None)
    known = lambda n: ask(n, "status", "transaction", sent).get("succeeded") is True
    until("a payment is known to all", lambda: sent and all(map(known, NAMES)), 120)
    stop(NAMES, signal.SIGKILL)
    say("all four killed at once")
    height = 0
    for n in NAMES:
        start(n)
    until("they are up again", lambda: all(status(n).get("height") for n in NAMES), 180)
    height = max(status(n)["height"] for n in NAMES)
    until("they go on", lambda: all(status(n).get("height", 0) >= height + 3 for n in NAMES), 180)
    assert all(map(known, NAMES)), "the payment was forgotten"
    roots = {}
    for n in NAMES:
        s = status(n)
        roots.setdefault(s["height"], set()).add(s["state_root"])
    assert all(len(r) == 1 for r in roots.values()), f"different states: {roots}"
    errors = {n: sum("ERROR" in line for line in open(f"{FOLDER}/{n}.log")) for n in NAMES}
    say("the payment is still known everywhere; errors in the logs:", errors)
    print("PASSED" if not any(errors.values()) else "FAILED: see the logs in " + FOLDER)
finally:
    stop(up(), signal.SIGTERM)
