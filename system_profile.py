import shlex

HOSTNAME = "web-prod-01"
KERNEL_RELEASE = "5.15.0-91-generic"
KERNEL_BUILD = "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023"
ARCH = "x86_64"
OS_NAME = "GNU/Linux"

PROC_VERSION = (
    f"Linux version {KERNEL_RELEASE} "
    "(buildd@lcy02-amd64-058) "
    "(x86_64-linux-gnu-gcc-11 (Ubuntu 11.4.0-1ubuntu1~22.04) "
    "11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) "
    f"{KERNEL_BUILD} {ARCH}\n"
)


def handle_system_command(command):
    """Return deterministic output for supported direct system commands."""
    try:
        parts = shlex.split(command)
    except ValueError:
        return None

    if not parts:
        return None

    executable = parts[0].split("/")[-1]
    args = parts[1:]

    if executable == "lsb_release":
        if args in (["-a"], ["--all"]):
            return (
                "LSB Version:\tcore-11.1.0ubuntu4-noarch\n"
                "Distributor ID:\tUbuntu\n"
                "Description:\tUbuntu 22.04.5 LTS\n"
                "Release:\t22.04\n"
                "Codename:\tjammy\n"
            )
        if args in (["-i"], ["--id"]):
            return "Ubuntu\n"
        if args in (["-d"], ["--description"]):
            return "Ubuntu 22.04.5 LTS\n"
        if args in (["-r"], ["--release"]):
            return "22.04\n"
        if args in (["-c"], ["--codename"]):
            return "jammy\n"
        return "Usage: lsb_release [options]\n"

    if executable == "hostnamectl":
        if not args or args == ["status"]:
            return (
                f" Static hostname: {HOSTNAME}\n"
                "       Icon name: computer-server\n"
                "        Chassis: server\n"
                "  Operating System: Ubuntu 22.04.5 LTS\n"
                f"            Kernel: Linux {KERNEL_RELEASE}\n"
                "      Architecture: x86-64\n"
            )
        if args in (["--static"], ["--transient"], ["--pretty"]):
            return HOSTNAME + "\n"
        return "hostnamectl: unsupported operation\n"


    if executable == "lscpu":
        return (
            "Architecture:                    x86_64\n"
            "CPU op-mode(s):                  32-bit, 64-bit\n"
            "Byte Order:                      Little Endian\n"
            "CPU(s):                          2\n"
            "On-line CPU(s) list:             0,1\n"
            "Vendor ID:                       GenuineIntel\n"
            "Model name:                      Intel(R) Xeon(R) CPU\n"
            "CPU family:                      6\n"
            "Model:                           85\n"
            "Thread(s) per core:              1\n"
            "Core(s) per socket:              2\n"
            "Socket(s):                       1\n"
            "Stepping:                        7\n"
            "Virtualization:                  VT-x\n"
            "Caches (sum of all):             32 MiB\n"
            "NUMA node(s):                    1\n"
            "NUMA node0 CPU(s):               0,1\n"
        )

    # Deterministic DMI responses to prevent host vendor disclosure
    if executable == "cat" and args and args[0].startswith("/sys/class/dmi/id/"):
        dmi_profiles = {
            "/sys/class/dmi/id/sys_vendor": "To Be Filled By O.E.M.\n",
            "/sys/class/dmi/id/product_name": "Standard PC\n",
            "/sys/class/dmi/id/board_vendor": "Intel Corporation\n",
            "/sys/class/dmi/id/product_version": "1.0\n",
            "/sys/class/dmi/id/board_name": "Standard Motherboard\n",
        }
        return dmi_profiles.get(args[0], "Not Specified\n")

    # Simulated CPU and memory information
    cpuinfo = """processor       : 0
vendor_id       : GenuineIntel
cpu family      : 6
model           : 85
model name      : Intel(R) Xeon(R) CPU
stepping        : 7
cpu MHz         : 2400.000
cache size      : 16384 KB
physical id     : 0
siblings        : 2
core id         : 0
cpu cores       : 2
fpu             : yes
fpu_exception   : yes
flags           : fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx lm constant_tsc rep_good nopl xtopology
\nprocessor       : 1
vendor_id       : GenuineIntel
cpu family      : 6
model           : 85
model name      : Intel(R) Xeon(R) CPU
stepping        : 7
cpu MHz         : 2400.000
cache size      : 16384 KB
physical id     : 0
siblings        : 2
core id         : 0
cpu cores       : 2
fpu             : yes
fpu_exception   : yes
flags           : fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx lm constant_tsc rep_good nopl xtopology
"""

    meminfo = """MemTotal:        3984580 kB
MemFree:         1250000 kB
MemAvailable:    3100000 kB
Buffers:           85000 kB
Cached:           950000 kB
SwapCached:            0 kB
Active:           800000 kB
Inactive:        1200000 kB
Active(anon):     350000 kB
Inactive(anon):   450000 kB
"""

    # Serve grep queries from simulated proc data, never the real host files.
    if executable == "grep" and args:
        patterns = [a for a in args if not a.startswith("-")]
        if len(patterns) >= 2:
            pattern, target = patterns[0], patterns[-1]
            if target in ("/proc/cpuinfo", "/proc/meminfo"):
                source = cpuinfo if target == "/proc/cpuinfo" else meminfo
                matches = [
                    line for line in source.splitlines(keepends=True)
                    if pattern in line
                ]
                limit = None
                for i, arg in enumerate(args):
                    if arg.startswith("-m") and arg[2:].isdigit():
                        limit = int(arg[2:])
                    elif arg == "-m" and i + 1 < len(args):
                        if args[i + 1].isdigit():
                            limit = int(args[i + 1])
                if limit is not None:
                    matches = matches[:limit]
                return "".join(matches)

    if executable == "cat" and args and args[0] in (
        "/proc/cpuinfo", "/proc/meminfo"
    ):
        output = cpuinfo if args[0] == "/proc/cpuinfo" else meminfo
        if "|" in args:
            pipe_index = args.index("|")
            pipe_args = args[pipe_index + 1:]
            if pipe_args and pipe_args[0] == "head":
                count = 10
                for i, arg in enumerate(pipe_args[1:]):
                    if arg.startswith("-") and arg[1:].isdigit():
                        count = int(arg[1:])
                    elif arg == "-n" and i + 2 <= len(pipe_args):
                        try:
                            count = int(pipe_args[i + 2])
                        except ValueError:
                            pass
                return "".join(output.splitlines(keepends=True)[:count])
        return output

    if executable == "ip" and args:
        if args[0] in ("addr", "address"):
            return (
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
                "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                "    inet 127.0.0.1/8 scope host lo\n"
                "       valid_lft forever preferred_lft forever\n"
                "2: ens33: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n"
                "    link/ether 00:50:56:aa:bb:cc brd ff:ff:ff:ff:ff:ff\n"
                "    inet 10.10.10.20/24 brd 10.10.10.255 scope global ens33\n"
                "       valid_lft forever preferred_lft forever\n"
            )
        if args[0] == "route":
            return (
                "default via 10.10.10.1 dev ens33 proto dhcp metric 100\n"
                "10.10.10.0/24 dev ens33 proto kernel scope link src 10.10.10.20\n"
            )

    if executable == "df" and "-h" in args:
        return (
            "Filesystem      Size  Used Avail Use% Mounted on\n"
            "/dev/sda1        40G  8.0G   30G  22% /\n"
            "tmpfs           400M     0  400M   0% /dev/shm\n"
        )

    if executable == "uptime":
        return " 15:00:00 up 12 days,  4:32,  1 user,  load average: 0.08, 0.12, 0.10\n"

    if executable == "hostname" and not args:
        return HOSTNAME + "\n"

    if executable == "uname":
        if not args:
            return "Linux\n"

        options = "".join(arg for arg in args if arg.startswith("-"))
        if not options:
            return None

        if options == "-a" or options == "--all":
            return (
                f"Linux {HOSTNAME} {KERNEL_RELEASE} {KERNEL_BUILD} "
                f"{ARCH} {ARCH} {ARCH} {OS_NAME}\n"
            )

        if options in ("-r", "--kernel-release"):
            return KERNEL_RELEASE + "\n"

        if options in ("-s", "--kernel-name"):
            return "Linux\n"

        if options in ("-m", "--machine"):
            return ARCH + "\n"

        if options in ("-n", "--nodename"):
            return HOSTNAME + "\n"

        if options in ("-o", "--operating-system"):
            return OS_NAME + "\n"

        if options in ("-v", "--kernel-version"):
            return KERNEL_BUILD + "\n"

    if (
        executable == "cat"
        and len(args) == 1
        and args[0] == "/proc/version"
    ):
        return PROC_VERSION

    return None
