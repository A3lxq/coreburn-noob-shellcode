# Fenwick Systems -- coreburnd (noob/shellcode build)

![banner](banner.jpeg)

**Difficulty: Noob tier.** The first box of **Coreburn**, a new
8-tier binary-exploitation/pwn ladder -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, auditing "Fenwick Systems," a legacy C-services vendor that
never modernized, one network service per tier, mitigations toggled
on deliberately as the ladder climbs.

This box: a custom TCP service (`coreburnd`) with a classic stack
buffer overflow and **zero mitigations** -- no canary, no PIE, no NX
(the stack is explicitly executable). Overflow the buffer, redirect
RIP, and land shellcode directly on the stack to get a shell as the
service account, then chain a SUID misconfiguration to root.
10 real scoring flags, no decoys.

**Mitigations compiled into this build:** none. `-fno-stack-protector
-no-pie -z execstack`. Verify for yourself with `readelf -l` /
`checksec` against the downloaded binary -- the point of this tier is
to see exactly what "nothing stopping you" looks like before later
tiers start taking things away one at a time.

**A platform note on ASLR:** kernel-level ASLR cannot be disabled on
this deployment platform (`personality(ADDR_NO_RANDOMIZE)` is silently
rejected under the container runtime's default seccomp profile, so it
stays on regardless of what the binary asks for). That's not this
tier's lesson, so `coreburnd` hands you a stack address straight,
honestly, via the `LEAK` command documented below -- later tiers make
you earn an equivalent leak through their own intended primitive
instead.

> "Every mitigation this binary was ever supposed to ship with is
> still off. Someone will fix this before it reaches the field.
> Someone always says that." — see [`STORY.md`](STORY.md) for the full
> case file.

## The service

Connect with `nc <host> <port>`. Commands:

- `HELP` -- usage text.
- `LEAK` -- prints the live stack address of the vulnerable buffer (see
  the ASLR note above).
- `ECHO <len>\n<len raw bytes>` -- echoes back up to 64 bytes of
  whatever you send into a fixed 64-byte stack buffer. `<len>` is not
  bounds-checked against that 64-byte buffer -- send more, and the rest
  keeps writing past it.

The compiled service binary (with your deployment's own flag 2 already
patched in, same as every box in this universe) is downloadable
read-only from the second exposed port, e.g. `GET /coreburnd`, so you
can disassemble it offline before touching the live service.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/coreburnd.c`, `docker/entrypoint.sh`,
the per-team `CTF_SECRET`/HMAC flag scheme) which the orchestrator
pulls in as a git submodule under its own
`boxes-src/coreburn-noob-shellcode/`.

To build and run it standalone for testing (from this repo's root):
```bash
docker build -t ctf-boxes/coreburn-noob-shellcode:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 7601:7601 -p 7701:7701 \
    ctf-boxes/coreburn-noob-shellcode:latest
```

`docker/exploit_test.py <port>` is a reference solve script exercising
the full intended exploit path (leak → RIP-control checkpoint → real
shellcode shell → OS-foothold chain) end to end against a running
instance -- useful both to verify a deployment and as a worked example
if you get stuck.

You'll need basic `objdump`/`gdb` comfort and an x86-64 shellcode of
your own (or one you trust) for this tier -- nothing more advanced is
required yet.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
