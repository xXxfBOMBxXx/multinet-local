Four lab runs made between 00:10 and 00:19 on 2026-12-20, while the machine was out of memory.
Kept because one of them shows a real weakness; the clean runs of the same scenarios are in the
parent folder.

Kernel log of that boot (journalctl -b -1 -k):

    Dec 20 00:05:02 kernel: Out of memory: Killed process 289105 (zcode) ...
    Dec 20 00:17:58 kernel: hwrng invoked oom-killer ...
    Dec 20 00:17:58 kernel: Out of memory: Killed process 290869 (zcode) ...
                 Free swap = 0kB, active_file:336kB (the page cache was gone)
    Dec 20 00:35:53 systemd[1]: Reached target reboot.target - System Reboot.

The two largest processes in the OOM dump, apart from the desktop, were two `python3` at about
1.2 GiB each: this lab's server and its digest helper, which at the time cached the whole
512 MiB content each. `scripts/lab/server.py` now caches 32 MiB and the digest helper none
(peak RSS 23 MiB).

What happened to the engine (lab-metric-gateway-20261220-001343):

    throughput per link (MiB/s, WAN1/WAN2, 5 s windows from download start)
    +0s  6.3/18.0   +4s  7.0/22.5   +9s  8.0/18.6   +14s  7.1/9.4   +19s  2.4/1.4
    +29s 0.0/0.0    +39s 0.1/0.0    +49s 0.1/0.0    +59s  0.0/0.0   +64s  0.0/0.0
    +69s 0.4/0.0    +74s 2.1/1.6    +79s 0.6/0.1    -> completed after 87 s (normally 19 s)

    daemon.log: 2 "stalled chunk cancelled" at +6 s, then 96 lines within one second at +67 s.

96 lines in a second cannot come from the 500 ms supervisor tick unless the tick had not run
for 48 s: `tokio::time::interval` hands back every missed tick at once. The supervisor task was
not scheduled for 48 s while the transfer stood still. The engine writes chunks with blocking
positional writes from inside its async tasks; with the page cache gone every write hit the
disk. That is the weakness, and the three other runs of that batch (17–18 s each) show it does
not occur under normal conditions. After the reboot the same scenario runs in 19 s
(../lab-metric-gateway-20261220-005539).

All four runs still completed with the correct SHA-256; they are not counted in the report's
"6 of 6".
