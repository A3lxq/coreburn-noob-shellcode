# Case File 1: coreburnd

Fenwick Systems has been running the same lineup of C network
services since the company was founded, and it shows. Nobody left who
wrote the original code still works there; nobody who's there now
wants to be the one who touches it. The services page uptime, not
quality, and uptime has never once asked whether `-fstack-protector`
was on.

Dax Oyelaran gets handed the audit nobody else wanted: go through
Fenwick's fleet of legacy services, one binary at a time, oldest
first, and write down exactly what's wrong. The oldest one still in
production is `coreburnd` -- a field-logging daemon nobody can
explain the full feature list of anymore, running on a box whose
decommission ticket has been open since 2019.

The first five minutes tell the whole story. No canary. No PIE. The
stack segment is marked executable, which on a binary this old wasn't
even a deliberate choice -- it's just what the toolchain defaulted to
back when this was last compiled, and nobody since has had a reason to
rebuild it. `ECHO` doesn't check how much it's told to copy. The
return address isn't hidden, isn't randomized relative to the buffer,
isn't protected by anything at all.

Dax doesn't need to find a clever bug. The clever bug would almost be
a compliment. What's actually here is just: nothing stopped him.
