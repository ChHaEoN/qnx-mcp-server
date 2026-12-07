"""Hand-written, imaginary outputs shaped like the QNX 8.0 utilities behind the second tool
set. PIDs, names, addresses and sizes are invented; network values use RFC 5737 / RFC 3849
documentation ranges and a locally administered MAC. Not captured from any target."""

TIMES_1 = (
    "     pid|tid|prio|STATE         |sutime|cpu|name\n"
    "     701|  1| 10r|RUNNING       | 1.000|  0|/data/demo/hog\n"
    "     701|  2| 10r|NANOSLEEP     | 0.010|  1|/data/demo/hog\n"
    "     804|  1|  9r|READY         | 0.200|  1|/data/demo/starved\n"
    "     900|  1| 10r|RECEIVE       | 0:59.550|  0|/data/demo/server\n"
    "     950|  1| 10r|NANOSLEEP     | 0.001|  0|/data/demo/gone\n"
    "     bad row\n"
)
TIMES_2 = (
    "     pid|tid|prio|STATE         |sutime|cpu|name\n"
    "     701|  1| 10r|RUNNING       | 2.900|  0|/data/demo/hog\n"
    "     701|  2| 10r|NANOSLEEP     | 0.012|  1|/data/demo/hog\n"
    "     804|  1|  9r|READY         | 0.201|  1|/data/demo/starved\n"
    "     900|  1| 10r|RECEIVE       | 1:00.050|  0|/data/demo/server\n"
    "     960|  1| 10r|RUNNING       | 0.004|  1|/data/demo/new\n"
)

MEMORY = (
    "     pid|tid|        code| data|       stack|name\n"
    "     701|  1|       1032K| 128K|  512K/1024K|/data/demo/hog\n"
    "     701|  2|       1032K| 128K|  256K/1024K|/data/demo/hog\n"
    "     804|  1|       6636K|1272K|   512K/512K|/data/demo/big\n"
    "     900|  1|        8192|   2M|   512K/768K|/data/demo/server\n"
    "     junk\n"
)

THREADS_701 = (
    "pid | tid | prio | STATE | Blocked | name\n"
    "701 | 1 | 10r | REPLY | server(900) 3s-1-2 | /data/demo/client\n"
    "701 | 2 | 10r | NANOSLEEP | | /data/demo/client\n"
)
ARGS_701 = "     pid|Arguments\n     701|--mode demo --rate 5\n"
FDS_701 = (
    "     pid name                         \n"
    "     701 /data/demo/client            \n"
    "\t   0      7 <pipe>:1\n"
    "\t   1      7 <pipe>:1\n"
    "\t   3   4103 /data/demo/settings.txt\n"
    "\t   0s      1 <procnto>:1\n"
    "\t   3s    900 <server>:1\n"
    "\tgarbage line\n"
)
DENIED = "pidin: introspection_get_proc_info() failed: Operation not permitted\n"

REGS_701 = (
    "     pid tid name\n"
    "     701   1 /data/demo/client\n"
    "   rdi:0000000000000001    rsi:0000000000000002    rdx:0000000000000003\n"
    "   rip:00000020000049aa     cs:0000005b         rflags:0000000000000246\n"
    "   rsp:0000001000000b28     ss:00000053\n"
    "\n"
    "     701   2 /data/demo/client\n"
    "   rip:0000003000000ab4     cs:0000005b         rflags:0000000000000246\n"
    "   rsp:0000001000001e70     ss:00000053\n"
)
MAPS_701 = (
    "     pid tid name                         prio STATE                      code  data   stack\n"
    "     701   1 /data/demo/client             10r REPLY                     1008K   92K  512K/768K\n"
    "             client                        @3000000000                 4096  8192\n"
    "             libc.so.6                     @2000000000                 668K  8192\n"
    "             **zero ELF**                  @20000a7000 (       0)            4096\n"
    "             **heap**                      @5000000000 (       0)             12K\n"
)

IFCONFIG = (
    "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> metric 0 mtu 16384\n"
    "\toptions=680003<RXCSUM,TXCSUM>\n"
    "\tinet 127.0.0.1 netmask 0xff000000\n"
    "\tinet6 ::1 prefixlen 128\n"
    "vtnet0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n"
    "\tether 02:00:00:00:00:01\n"
    "\tinet 192.0.2.15 netmask 0xffffff00 broadcast 192.0.2.255\n"
    "\tinet6 2001:db8::15 prefixlen 64 autoconf\n"
    "\tstatus: active\n"
    "pflog0: flags=0<> metric 0 mtu 33152\n"
)
ROUTES = (
    "Routing tables\n\nInternet:\n"
    "Destination        Gateway            Flags         Netif Expire\n"
    "default            192.0.2.1          UGS          vtnet0\n"
    "192.0.2.0/24       link#5             U            vtnet0\n"
    "\nInternet6:\n"
    "Destination                       Gateway                       Flags         Netif Expire\n"
    "::1                               link#2                        UHS             lo0\n"
)
SOCKETS = (
    "Active Internet connections (including servers)\n"
    "Proto Recv-Q Send-Q Local Address          Foreign Address        (state)\n"
    "tcp4       0      0 192.0.2.15.22          203.0.113.9.40000      ESTABLISHED\n"
    "tcp4       0      0 *.47000                *.*                    LISTEN\n"
    "udp4       0      0 *.68                   *.*\n"
    "Active UNIX domain sockets\n"
    "Address          Type   Recv-Q Send-Q            Inode             Conn             Refs\n"
    "      1000000280 stream      0      0                0                0                0\n"
    "      1000000380 stream      0      0                0                0                0\n"
)

MOUNTS = (
    "ifs on / type ifs \n/dev/hd0t179 on /data type qnx6 \n/dev/shmem on /dev/shmem type shmem \n"
)
DF = (
    "Filesystem            512-blocks      Used Available Capacity  Mounted on\n"
    "ifs                        20000     20000         0     100%  /\n"
    "/dev/hd0t179              120000     10000    110000       9%  /data/\n"
    "/dev/hd0                  300000    300000         0     100%\n"
)

ADDR2LINE = "spin_inner\n/src/demo/client.c:42\n??\n??:0\n"

GDB = (
    "[New pid 701 tid 1]\n"
    "[New pid 701 tid 2]\n"
    "Program terminated with signal SIGSEGV, Segmentation fault.\n"
    "#0  MsgSendv () at /builds/lib/c/MsgSendv.S:11\n"
    "[Current thread is 1 (pid 701 tid 1)]\n"
    "\n"
    "Thread 2 (pid 701 tid 2):\n"
    "#0  0x0000003000000ab4 in spin_inner () at /src/demo/client.c:42\n"
    "#1  0x0000003000000b10 in worker (...) at /src/demo/client.c:50\n"
    "#2  0xffffffffffffffff in ?? ()\n"
    "\n"
    "Thread 1 (pid 701 tid 1):\n"
    "#0  MsgSendv () at /builds/lib/c/MsgSendv.S:11\n"
    "#1  0x00000020000049aa in ?? () from /symbols/libc.so.6\n"
)

# `pidin -p 701 -F "%a|%b|%i|%n"` as a non-root account sees it: the mask column is empty.
RUNMASK_701 = (
    "     pid|tid||name\n     701|  1||/data/demo/client\n     701|  2||/data/demo/client\n"
)
