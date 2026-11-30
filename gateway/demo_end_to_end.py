"""End-to-end demo of the whole Secure File Transfer Gateway, for the video.

    python -m gateway.demo_end_to_end            # runs straight through
    python -m gateway.demo_end_to_end --pause    # waits for Enter between steps
    python -m gateway.demo_end_to_end --keep     # keep the temp folder to show it

It starts the real TLS gateway with encrypted storage
on localhost in a temp folder, then plays a client through:

  1. TLS connection with certificate checking
  2. Upload with an API key -> AES-256-CBC + HMAC at rest -> signed receipt
  3. What is actually on disk (ciphertext only)
  4. Download -> HMAC + SHA-256 + signature checked -> plaintext
  5. Sensitive file: password (factor 1) + key-file challenge (factor 2)
  6. Attacks that must fail: bad/under-privileged keys, path traversal,
     replayed 2FA challenge, tampered and swapped files at rest,
     upload flooding (rate limit) and password guessing (lockout)

Nothing here touches the real secrets/ or storage_data/ folders.

"""
import argparse
import hashlib
import json
import logging
import shutil
import struct
import sys
import tempfile
from pathlib import Path

from gateway.dev_env import start_dev_gateway

PAUSE = False
GREEN, RED, BOLD, END = "\033[32m", "\033[31m", "\033[1m", "\033[0m"


def step(title):
    if PAUSE:
        input(f"\n{BOLD}[Enter] -> {title}{END}")
    print(f"\n{BOLD}=== {title} ==={END}")


def show(label, resp):
    ok = resp.status < 400
    colour = GREEN if ok else RED
    print(f"  {label}: {colour}HTTP {resp.status}{END}", end="")
    if resp.headers.get("content-type") == "application/json":
        body = resp.json()
        if "receipt" in body:
            body = {**body, "receipt": "<signed receipt, see below>"}
        print(f"  {json.dumps(body)}")
    else:
        print(f"  ({len(resp.body)} bytes)")


def expect(cond, msg):
    print(f"  {GREEN + 'PASS' if cond else RED + 'FAIL'}{END}  {msg}")
    if not cond:
        sys.exit(1)


def peek_container(path: Path):
    """Print the public header of an SFTG2 container and a slice of ciphertext."""
    blob = path.read_bytes()
    (hlen,) = struct.unpack(">I", blob[5:9])
    hdr = json.loads(blob[9:9 + hlen])
    print(f"  file on disk: {path.relative_to(path.parents[2])}  ({len(blob)} bytes)")
    print(f"  magic: {blob[:5]!r}")
    for k in ("cipher", "padding", "mac", "key_wrap", "filename", "file_size",
              "num_chunks", "iv", "sender_key_sha256"):
        print(f"    {k:18} {hdr.get(k)}")
    print(f"    {'wrapped_key':18} {hdr['wrapped_key'][:44]}... (RSA-OAEP)")
    print(f"  ciphertext sample: {blob[-48:-32].hex()}")


def main():
    global PAUSE
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--pause", action="store_true", help="wait for Enter between steps")
    ap.add_argument("--keep", action="store_true", help="keep the temp folder")
    args = ap.parse_args()
    PAUSE = args.pause
    logging.getLogger("gateway").setLevel(logging.CRITICAL)   # keep output readable

    tmp = Path(tempfile.mkdtemp(prefix="sfg_demo_"))
    step("Start the gateway (TLS 1.2+, single-threaded, localhost)")
    gw = start_dev_gateway(tmp)
    c = gw.client
    print(f"  listening on https://localhost:{c.port}   (temp folder: {tmp})")
    print("  client trusts ONLY the gateway's certificate (verification on)")

    try:
        report = (b"CYS 492 quarterly report\n" + b"Revenue is up 12 percent.\n" * 4000)

        # ------------------------------------------------------------ 2
        step("Upload a normal file with an upload API key")
        r = c.upload(gw.upload_key, "report.txt", report)
        show("POST /files/upload report.txt", r)
        up = r.json()
        print("  receipt:", json.dumps(up["receipt"]["receipt"], indent=4))
        print(f"  signature (RSA-PSS): {up['receipt']['signature'][:40]}...")

        step("Client verifies the signed delivery receipt")
        key = c.fetch_receipt_key()
        body = c.check_receipt(up, report, key)
        my_hash = hashlib.sha256(report).hexdigest()
        print(f"  my SHA-256      {my_hash}")
        print(f"  receipt SHA-256 {body['file_sha256']}")
        expect(body["file_sha256"] == my_hash, "receipt signature valid and matches what I sent")

        # ------------------------------------------------------------ 3
        step("What the storage folder actually holds")
        stored = tmp / "storage" / "normal" / "report.txt.sftg"
        peek_container(stored)
        expect(b"Revenue" not in stored.read_bytes(), "no plaintext in the stored file")

        # ------------------------------------------------------------ 4
        step("Download with a download-only key (decrypt + verify)")
        d = c.download(gw.download_key, "report.txt")
        show("GET /files/download report.txt", d)
        expect(d.body == report, "downloaded bytes identical to the original")
        expect(d.headers["x-content-sha256"] == my_hash, "X-Content-SHA256 header matches")

        # ------------------------------------------------------------ 5
        step("Sensitive file: upload, then try to download WITHOUT 2FA")
        payroll = b"name,salary\nalice,100000\nbob,95000\n"
        show("POST upload payroll.csv (X-Sensitive: true)",
             c.upload(gw.upload_key, "payroll.csv", payroll, sensitive=True))
        d = c.download(gw.download_key, "payroll.csv")
        show("GET payroll.csv, API key only", d)
        expect(d.status == 401, "API key alone is not enough for a sensitive file")

        step("Login: factor 1 = password, factor 2 = key-file challenge")
        r = c.login(gw.username, gw.password)
        show(f"POST /auth/challenge as {gw.username}", r)
        ch = r.json()
        answer = c.answer_challenge(gw.keyfile_secret, ch["challenge"])
        print(f"  challenge  {ch['challenge'][:32]}...  (random, single use, 30 s)")
        print(f"  response   {answer[:32]}...  = HMAC-SHA256(key file, challenge)")
        print("  (the key-file secret itself never crosses the network)")
        d = c.download(gw.download_key, "payroll.csv", ch["challenge_id"], answer)
        show("GET payroll.csv with 2FA", d)
        expect(d.body == payroll, "sensitive file decrypted after both factors")

        # ------------------------------------------------------------ 6
        step("Attack 1: replay the same 2FA answer")
        d = c.download(gw.download_key, "payroll.csv", ch["challenge_id"], answer)
        show("GET payroll.csv, replayed challenge", d)
        expect(d.status == 401, "challenge cannot be reused")

        step("Attack 2: forged / under-privileged API keys, path traversal")
        forged = gw.upload_key[:-4] + "beef"
        show("upload with forged key ", r1 := c.upload(forged, "x.txt", b"x"))
        show("upload with download-only key", r2 := c.upload(gw.download_key, "x.txt", b"x"))
        show("download ../secrets/users.json", r3 := c.download(gw.download_key, "../secrets/users.json"))
        expect((r1.status, r2.status, r3.status) == (401, 403, 400),
               "HMAC-signed keys, permissions and name checks hold")

        step("Attack 3: flip ONE bit of the stored ciphertext")
        blob = bytearray(stored.read_bytes())
        blob[-200] ^= 0x01
        stored.write_bytes(bytes(blob))
        d = c.download(gw.download_key, "report.txt")
        show("GET report.txt after tampering", d)
        expect(d.status == 500 and b"Revenue" not in d.body,
               "per-chunk HMAC catches it; nothing is served")

        step("Attack 4: swap two stored files on disk")
        c.upload(gw.upload_key, "notes.txt", b"harmless notes")
        sens = tmp / "storage" / "sensitive" / "payroll.csv.sftg"
        shutil.copy(sens, tmp / "storage" / "normal" / "notes.txt.sftg")
        d = c.download(gw.download_key, "notes.txt")
        show("GET notes.txt (really payroll's container)", d)
        expect(d.status == 500, "signed filename in the header stops the swap (no 2FA bypass)")

        # ----------------------------------------------
        step("Attack 5: upload flood (limit: 5 uploads / minute per key and IP)")
        gw.state.upload_limiter.reset()   # fresh counters so the video shows all 5
        codes = []
        for i in range(6):
            r = c.upload(gw.upload_key, f"spam{i}.txt", b"spam")
            codes.append(r.status)
            if r.status == 429:
                print(f"  upload spam{i}.txt: {RED}HTTP 429{END}  "
                      f"Retry-After: {r.headers.get('retry-after')} s")
                break
            print(f"  upload spam{i}.txt: {GREEN}HTTP {r.status}{END}")
        expect(codes == [201] * 5 + [429], "6th upload inside a minute is refused with 429")

        step("Attack 6: password guessing -> lockout")
        gw.state.lockout.reset()          # earlier attacks already counted failures
        for i in range(6):
            r = c.login(gw.username, f"guess-{i}")
            show(f"login attempt {i + 1} with a wrong password", r)
            if r.status == 429:
                break
        r = c.login(gw.username, gw.password)
        show("login with the CORRECT password during lockout", r)
        expect(r.status == 429, "after 5 failures the IP is locked out for 60 s")

        print(f"\n{GREEN}{BOLD}All checks passed.{END}")
    finally:
        gw.stop()
        if args.keep:
            print(f"Temp folder kept: {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
