import csv
import math
import os
import statistics
import sys
import time
from collections import defaultdict

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (ec, ed25519, mldsa, mlkem, padding, rsa, x25519)
from cryptography.hazmat.primitives.ciphers.aead import (AESGCM, AESGCMSIV, ChaCha20Poly1305)

RUNS = 101
RSA_KEYGEN_RUNS = 21
AEAD_LENGTHS = [64, 1024, 16384, 1048576]


#one liner for versions: 
#python -c "import sys, cryptography; from cryptography.hazmat.backends.openssl.backend import backend; print(sys.version); print(cryptography.__version__); print(backend.openssl_version_text())"

#class for recording time and writing results to a CSV file
class Recorder:
    def __init__(self, path):
        self.file = open(path, "w", newline="")
        self.out = csv.writer(self.file)
        self.out.writerow(["part", "algorithm", "operation",
                           "message_bytes", "run", "nanoseconds"])

    #before param is for AEAD nonces, it's called before timing before each run
    #fn is the function to time, usually no args (except the AEAD nonces)
    def measure(self, part, algorithm, operation, fn, runs=RUNS,
                message_bytes=0, before=None):
        clock = time.perf_counter_ns
        rows = []
        for run in range(runs):
            if before is None:
                t0 = clock()
                fn()
                t1 = clock()
            else:
                arg = before()
                t0 = clock()
                fn(arg)
                t1 = clock()
            rows.append((part, algorithm, operation, message_bytes, run, t1 - t0))
        self.out.writerows(rows)
        self.file.flush()
        print(f"  {algorithm:<16} {operation:<12} {message_bytes:>8}  done",
              flush=True)

    def close(self):
        self.file.close()


#KEMs

OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(), label=None)


def bench_rsa_oaep(rec, bits):
    name = f"RSA-OAEP-{bits}"
    rec.measure("kem", name, "keygen",
                lambda: rsa.generate_private_key(65537, bits),
                runs=RSA_KEYGEN_RUNS)
    priv = rsa.generate_private_key(65537, bits)
    pub = priv.public_key()

    def encapsulate():
        secret = os.urandom(32)
        return secret, pub.encrypt(secret, OAEP)

    def decapsulate():
        return priv.decrypt(ct, OAEP)

    rec.measure("kem", name, "encapsulate", encapsulate)
    _, ct = encapsulate()
    rec.measure("kem", name, "decapsulate", decapsulate)


def bench_ecdh(rec, curve_cls, bits):
    name = f"ECDH-P-{bits}"
    curve = curve_cls()
    rec.measure("kem", name, "keygen", lambda: ec.generate_private_key(curve))
    priv = ec.generate_private_key(curve)
    pub = priv.public_key()

    def encapsulate():
        eph = ec.generate_private_key(curve)
        secret = eph.exchange(ec.ECDH(), pub)
        ct = eph.public_key().public_bytes(serialization.Encoding.X962, 
                        serialization.PublicFormat.UncompressedPoint)
        return secret, ct

    def decapsulate():
        eph_pub = ec.EllipticCurvePublicKey.from_encoded_point(curve, ct)
        return priv.exchange(ec.ECDH(), eph_pub)

    rec.measure("kem", name, "encapsulate", encapsulate)
    _, ct = encapsulate()
    rec.measure("kem", name, "decapsulate", decapsulate)


def bench_x25519(rec):
    name = "X25519"
    rec.measure("kem", name, "keygen", x25519.X25519PrivateKey.generate)
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key()

    def encapsulate():
        eph = x25519.X25519PrivateKey.generate()
        secret = eph.exchange(pub)
        return secret, eph.public_key().public_bytes_raw()

    def decapsulate():
        eph_pub = x25519.X25519PublicKey.from_public_bytes(ct)
        return priv.exchange(eph_pub)

    rec.measure("kem", name, "encapsulate", encapsulate)
    _, ct = encapsulate()
    rec.measure("kem", name, "decapsulate", decapsulate)


def bench_mlkem(rec, key_cls, level):
    name = f"ML-KEM-{level}"
    rec.measure("kem", name, "keygen", key_cls.generate)
    priv = key_cls.generate()
    pub = priv.public_key()
    rec.measure("kem", name, "encapsulate", pub.encapsulate)
    _, ct = pub.encapsulate()   # returns (shared_secret, ciphertext)
    rec.measure("kem", name, "decapsulate", lambda: priv.decapsulate(ct))


#digital signatures

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                  salt_length=padding.PSS.DIGEST_LENGTH)


def bench_rsa_pss(rec, bits, msg):
    name = f"RSA-PSS-{bits}"
    rec.measure("signature", name, "keygen",
                lambda: rsa.generate_private_key(65537, bits),
                runs=RSA_KEYGEN_RUNS)
    priv = rsa.generate_private_key(65537, bits)
    pub = priv.public_key()
    rec.measure("signature", name, "sign",
                lambda: priv.sign(msg, PSS, hashes.SHA256()))
    sig = priv.sign(msg, PSS, hashes.SHA256())
    rec.measure("signature", name, "verify",
                lambda: pub.verify(sig, msg, PSS, hashes.SHA256()))


def bench_ecdsa(rec, curve_cls, hash_cls, bits, msg):
    name = f"ECDSA-P-{bits}"
    curve = curve_cls()
    alg = ec.ECDSA(hash_cls())
    rec.measure("signature", name, "keygen",
                lambda: ec.generate_private_key(curve))
    priv = ec.generate_private_key(curve)
    pub = priv.public_key()
    rec.measure("signature", name, "sign", lambda: priv.sign(msg, alg))
    sig = priv.sign(msg, alg)
    rec.measure("signature", name, "verify", lambda: pub.verify(sig, msg, alg))


def bench_simple_sig(rec, name, key_cls, msg):
    """Ed25519 and ML-DSA: the message is passed directly to the key."""
    rec.measure("signature", name, "keygen", key_cls.generate)
    priv = key_cls.generate()
    pub = priv.public_key()
    rec.measure("signature", name, "sign", lambda: priv.sign(msg))
    sig = priv.sign(msg)
    rec.measure("signature", name, "verify", lambda: pub.verify(sig, msg))


#authenticated encryption

def bench_aead(rec, name, cipher_cls, key_bytes):
    for length in AEAD_LENGTHS:
        aead = cipher_cls(os.urandom(key_bytes))
        msg = os.urandom(length)
        new_nonce = lambda: os.urandom(12)
        rec.measure("aead", name, "encrypt",
                    lambda nonce: aead.encrypt(nonce, msg, None),
                    message_bytes=length, before=new_nonce)
        nonce = os.urandom(12)
        ct = aead.encrypt(nonce, msg, None)
        rec.measure("aead", name, "decrypt",
                    lambda: aead.decrypt(nonce, ct, None),
                    message_bytes=length)


#analysis: tables and plots from raw.csv

KEM_ALGS = ["RSA-OAEP-3072", "RSA-OAEP-7680", "ECDH-P-256", "ECDH-P-384",
            "ECDH-P-521", "X25519", "ML-KEM-768", "ML-KEM-1024"]
SIG_ALGS = ["RSA-PSS-3072", "RSA-PSS-7680", "ECDSA-P-256", "ECDSA-P-384",
            "ECDSA-P-521", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
AEAD_ALGS = ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305",
             "AES-256-GCM-SIV"]
COLOURS = ["#5b5ea6", "#d9879a", "#5aa56b", "#d9a441"]


def pyplot():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    return plt


def load(path):
    data = defaultdict(list)
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            if int(row["run"]) == 0:          # warm-up
                continue
            key = (row["algorithm"], row["operation"], int(row["message_bytes"]))
            data[key].append(int(row["nanoseconds"]))
    stats = {}
    for key, ns in data.items():
        q1, _, q3 = statistics.quantiles(ns, n=4)
        stats[key] = (statistics.median(ns) / 1e6, (q3 - q1) / 1e6, len(ns))
    return stats


def sig(x, digits=3):
    if x == 0:
        return "0"
    places = digits - 1 - math.floor(math.log10(abs(x)))
    rounded = round(x, places)
    if places <= 0:
        return f"{int(rounded):,}"
    return f"{rounded:.{places}f}"


def check_counts(stats, algs, ops, lengths=(0,)):
    for a in algs:
        for op in ops:
            for n in lengths:
                if (a, op, n) not in stats:
                    raise SystemExit(f"missing data for {a} {op} {n}")

#html table because it is the easiest to copy to word
def write_tables(outdir, name, header, rows, groups):
    nlead = len(header) - 2 * len(groups)
    border = "border-bottom:1px solid black;"
    mono = "font-family:Consolas,'Courier New',monospace;"
    cell = "padding:2px 8px;"
    html = ["<!doctype html>", '<html><head><meta charset="utf-8">',
            f"<title>table_{name}</title></head><body>",
            '<table style="border-collapse:collapse;'
            'border-top:1.5px solid black;border-bottom:1.5px solid black;">']
    #first header row: one cell per operation, spanning Median and IQR
    tr = [f'<th style="{cell}"></th>' * nlead]
    tr += [f'<th colspan="2" style="{cell}{mono}{border}text-align:center">{g}</th>'
           for g in groups]
    html.append("<tr>" + "".join(tr) + "</tr>")
    #second header row: Algorithm (Message), Median, IQR, ...
    tr = [f'<th style="{cell}{border}text-align:left">{h}</th>'
          for h in header[:nlead]]
    tr += [f'<th style="{cell}{border}text-align:right">{h}</th>'
           for h in ["Median", "IQR"] * len(groups)]
    html.append("<tr>" + "".join(tr) + "</tr>")
    for r in rows:
        tr = [f'<td style="{cell}{mono}">{r[0]}</td>']
        tr += [f'<td style="{cell}text-align:right">{c}</td>' for c in r[1:]]
        html.append("<tr>" + "".join(tr) + "</tr>")
    html += ["</table>", "</body></html>"]
    with open(os.path.join(outdir, f"table_{name}.html"), "w",
              encoding="utf-8") as f:
        f.write("\n".join(html) + "\n")


def bar_plot(outdir, name, stats, algs, ops, title):
    plt = pyplot()
    fig, ax = plt.subplots(figsize=(11, 5))
    width = 0.8 / len(ops)
    for i, op in enumerate(ops):
        xs = [j + (i - (len(ops) - 1) / 2) * width for j in range(len(algs))]
        ys = [stats[(a, op, 0)][0] for a in algs]
        ax.bar(xs, ys, width, label=op, color=COLOURS[i], edgecolor="black",
               linewidth=0.5)
    ax.set_yscale("log")
    ax.set_xticks(range(len(algs)))
    ax.set_xticklabels(algs, rotation=20, ha="right", fontfamily="monospace")
    ax.set_ylabel("Median time (ms)")
    ax.set_xlabel("Algorithm")
    ax.set_title(title)
    ax.grid(axis="y", which="major", alpha=0.4)
    ax.legend(prop={"family": "monospace"})
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, f"plot_{name}.png"), dpi=200)
    plt.close(fig)


def aead_plot(outdir, stats, title):
    plt = pyplot()
    fig, ax = plt.subplots(figsize=(8, 5.5))
    markers = ["o", "s", "^", "D"]
    for i, a in enumerate(AEAD_ALGS):
        ys = [stats[(a, "encrypt", n)][0] for n in AEAD_LENGTHS]
        ax.plot(AEAD_LENGTHS, ys, marker=markers[i], color=COLOURS[i], label=a)
    ax.set_xscale("log", base=2)
    ax.set_yscale("log")
    ax.set_xticks(AEAD_LENGTHS)
    ax.set_xticklabels(["64 B", "1 KiB", "16 KiB", "1 MiB"])
    ax.set_xlabel("Message length (bytes, log scale)")
    ax.set_ylabel("Median encrypt time (ms)")
    ax.set_title(title)
    ax.grid(which="major", alpha=0.4)
    ax.legend(prop={"family": "monospace"})
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "plot_aead.png"), dpi=200)
    plt.close(fig)


def analyse(outdir):
    stats = load(os.path.join(outdir, "raw.csv"))
    label = os.path.basename(os.path.normpath(outdir))

    ops = ["keygen", "encapsulate", "decapsulate"]
    check_counts(stats, KEM_ALGS, ops)
    rows = [[a] + [sig(v) for op in ops for v in stats[(a, op, 0)][:2]]
            for a in KEM_ALGS]
    write_tables(outdir, "kem", ["Algorithm"] + ["Median", "IQR"] * 3, rows, ops)
    bar_plot(outdir, "kem", stats, KEM_ALGS, ops,
             f"Key establishment: median time per operation ({label})")

    ops = ["keygen", "sign", "verify"]
    check_counts(stats, SIG_ALGS, ops)
    rows = [[a] + [sig(v) for op in ops for v in stats[(a, op, 0)][:2]]
            for a in SIG_ALGS]
    write_tables(outdir, "signature", ["Algorithm"] + ["Median", "IQR"] * 3,
                 rows, ops)
    bar_plot(outdir, "signature", stats, SIG_ALGS, ops,
             f"Digital signatures: median time per operation ({label})")

    ops = ["encrypt", "decrypt"]
    check_counts(stats, AEAD_ALGS, ops, AEAD_LENGTHS)
    rows = [[a, f"{n:,}"] + [sig(v) for op in ops for v in stats[(a, op, n)][:2]]
            for a in AEAD_ALGS for n in AEAD_LENGTHS]
    write_tables(outdir, "aead",
                 ["Algorithm", "Message (B)"] + ["Median", "IQR"] * 2, rows, ops)
    aead_plot(outdir, stats,
              f"Authenticated encryption: median encrypt time ({label})")
    print(f"{outdir}: tables and plots written")


#main

def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python my_project.py OUTPUT_DIR")
    outdir = sys.argv[1]
    run_benchmarks(outdir)
    try:
        analyse(outdir)
    except ImportError:
        print("matplotlib is not installed: raw.csv is complete, but no tables "
              "or plots were made.")


def run_benchmarks(outdir):
    os.makedirs(outdir, exist_ok=True)
    rec = Recorder(os.path.join(outdir, "raw.csv"))
    start = time.time()

    print("Key establishment")
    bench_rsa_oaep(rec, 3072)
    bench_rsa_oaep(rec, 7680)
    bench_ecdh(rec, ec.SECP256R1, 256)
    bench_ecdh(rec, ec.SECP384R1, 384)
    bench_ecdh(rec, ec.SECP521R1, 521)
    bench_x25519(rec)
    bench_mlkem(rec, mlkem.MLKEM768PrivateKey, 768)
    bench_mlkem(rec, mlkem.MLKEM1024PrivateKey, 1024)

    print("Digital signatures")
    msg = os.urandom(1024)
    bench_rsa_pss(rec, 3072, msg)
    bench_rsa_pss(rec, 7680, msg)
    bench_ecdsa(rec, ec.SECP256R1, hashes.SHA256, 256, msg)
    bench_ecdsa(rec, ec.SECP384R1, hashes.SHA384, 384, msg)
    bench_ecdsa(rec, ec.SECP521R1, hashes.SHA512, 521, msg)
    bench_simple_sig(rec, "Ed25519", ed25519.Ed25519PrivateKey, msg)
    bench_simple_sig(rec, "ML-DSA-44", mldsa.MLDSA44PrivateKey, msg)
    bench_simple_sig(rec, "ML-DSA-65", mldsa.MLDSA65PrivateKey, msg)
    bench_simple_sig(rec, "ML-DSA-87", mldsa.MLDSA87PrivateKey, msg)

    print("Authenticated encryption")
    bench_aead(rec, "AES-128-GCM", AESGCM, 16)
    bench_aead(rec, "AES-256-GCM", AESGCM, 32)
    bench_aead(rec, "ChaCha20-Poly1305", ChaCha20Poly1305, 32)
    bench_aead(rec, "AES-256-GCM-SIV", AESGCMSIV, 32)

    rec.close()
    print(f"Finished in {time.time() - start:.0f} s; wrote {outdir}/raw.csv")


if __name__ == "__main__":
    main()
