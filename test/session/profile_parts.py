#!/usr/bin/env python3
"""profile_parts.py <starts> <profile>...

Where a binder's CPU went over its bursts, by part: reads the CPU profiles
burst.sh has warmstart write with C8S_BURST_PROFILE=1 (<work>/warmstart.pprof.<n>)
and prints each part's time a start, of <starts> starts in all, with the
samples it rests on. It needs the Go toolchain (go tool pprof).

A sample belongs to the first part, in the order below, that its stack
names. The certificate chain a quote brings is checked twice a quote: once
by the attestation library's own pass over the quote, which is given no
documents of the vendor's and so judges only that chain, and once by the
engine's pass, which the engine remembers a burst long. The first is given
apart, by what it spends: certificate signatures, the path it builds, and
the signatures of the revocation lists.
"""
import re
import subprocess
import sys

# What the attestation library's first pass spends on the chain a quote
# brings, by the call it makes for it.
FIRST_PASS = "attestation/tdx.VerifyQuoteBytes"
CHAIN = "verify.verifyPCKCertificationChain"
CHAIN_PARTS = [
    ("certificate signatures", r"verify\.validateCertificate"),
    ("the path x509 builds and checks", r"crypto/x509\.\(\*Certificate\)\.Verify"),
    ("revocation lists' signatures", r"verify\.validateCRL"),
]

# A part, and what a stack of it names. The runtime's collector comes first:
# its work sits under whatever allocated last.
PARTS = [
    ("the runtime's garbage collection", r"runtime\.(gcBgMarkWorker|gcAssistAlloc|bgsweep|gcDrain)"),
    ("the quote's chain in the library's first pass", None),
    ("the rest of judging the bound evidence", r"pkg/session\.(VerifyBound|VerifyAttestation)\b"),
    ("the bind's receipt", r"pkg/session\.VerifyBoundReceipt"),
    ("the authorization sealed with the bind", r"operatorauth\.\(\*Signer\)\.(authorization|AuthorizationFor)"),
    ("sealing the first command and its credential", r"pkg/session\.SealWithBind"),
    ("making and signing the bind", r"pkg/session\.(NewBind|ParseBind)|operatorauth\.NewSignerFromKeyPEM"),
    ("TLS", r"crypto/tls\."),
    ("the daemon's call", r"pkg/session/daemon\.|google\.golang\.org/grpc"),
]
OTHER = "everything else"


def samples(path):
    """Each sample of a profile as its milliseconds and its stack, leaf first."""
    text = subprocess.run(["go", "tool", "pprof", "-traces", path], check=True, capture_output=True, text=True).stdout
    for block in re.split(r"(?m)^-+\+-+$", text)[1:]:
        lines = [line for line in block.split("\n") if line.strip()]
        if not lines:
            continue
        m = re.match(r"\s*([0-9.]+)(us|ms|s)\s+(.*)", lines[0])
        if not m:
            continue
        ms = float(m.group(1)) * {"us": 0.001, "ms": 1, "s": 1000}[m.group(2)]
        yield ms, [m.group(3).strip()] + [line.strip() for line in lines[1:]]


def part_of(stack):
    whole = "\n".join(stack)
    for name, pattern in PARTS:
        if pattern is None:
            if FIRST_PASS in whole and CHAIN in whole:
                for sub, sub_pattern in CHAIN_PARTS:
                    if re.search(sub_pattern, whole):
                        return name, sub
                return name, "the rest of it"
        elif re.search(pattern, whole):
            return name, None
    return OTHER, None


def main():
    if len(sys.argv) < 3 or not sys.argv[1].isdigit() or int(sys.argv[1]) < 1:
        sys.exit(__doc__)
    starts = int(sys.argv[1])
    total, count = {}, {}
    for path in sys.argv[2:]:
        for ms, stack in samples(path):
            key = part_of(stack)
            total[key] = total.get(key, 0) + ms
            count[key] = count.get(key, 0) + 1
    if not total:
        sys.exit("no sample in " + ", ".join(sys.argv[2:]))
    everything = sum(total.values())
    print(f"the binder's own CPU over {len(sys.argv) - 2} bursts, {starts} starts: {everything / starts:.2f} ms a start ({sum(count.values())} samples)")
    for name in [name for name, _ in PARTS] + [OTHER]:
        keys = [key for key in total if key[0] == name]
        if not keys:
            continue
        print(f"  {name:48} {sum(total[k] for k in keys) / starts:6.2f} ms a start ({sum(count[k] for k in keys)} samples)")
        for sub in [sub for sub, _ in CHAIN_PARTS] + ["the rest of it"]:
            if (name, sub) in total:
                print(f"    {sub:46} {total[(name, sub)] / starts:6.2f} ms a start ({count[(name, sub)]} samples)")


if __name__ == "__main__":
    main()
