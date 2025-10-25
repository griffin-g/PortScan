import socket
import sys
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed

commonPorts = [
    20, 21,    # FTP (data/control)
    22,        # SSH
    23,        # Telnet
    25,        # SMTP
    53,        # DNS
    67, 68,    # DHCP
    80,        # HTTP
    110,       # POP3
    123,       # NTP
    143,       # IMAP
    161,       # SNMP
    194,       # IRC
    389,       # LDAP
    443,       # HTTPS
    465, 587,  # SMTPS / SMTP Submission
    631,       # IPP (printing)
    636,       # LDAPS
    993, 995,  # IMAPS, POP3S
    1433,      # MSSQL
    1521,      # Oracle
    2049,      # NFS
    3306,      # MySQL
    3389,      # RDP
    5060, 5061,# SIP (voip)
    5432,      # PostgreSQL
    5900,      # VNC
    6379,      # Redis
    8080, 8443 # HTTP-alt / HTTPS-alt
]

ACK_CODES = {
    0:     ("SUCCESS", "Connection established."),
    11:    ("EAGAIN", "Resource temporarily unavailable or try again."),
    22:    ("EINVAL", "Invalid argument (bad address or closed socket)."),
    101:   ("ENETUNREACH", "Network unreachable (no route to network)."),
    103:   ("ECONNABORTED", "Connection aborted locally."),
    104:   ("ECONNRESET", "Connection reset by peer (remote side closed connection)."),
    110:   ("ETIMEDOUT", "Connection attempt timed out."),
    111:   ("ECONNREFUSED", "Connection refused (port closed)."),
    113:   ("EHOSTUNREACH", "No route to host."),
    115:   ("EINPROGRESS", "Connection in progress (non-blocking socket)."),
    10013: ("WSAEACCES", "Permission denied (firewall or privilege issue)."),
    10035: ("WSAEWOULDBLOCK", "Resource temporarily unavailable (non-blocking)."),
    10036: ("WSAEINPROGRESS", "Operation now in progress."),
    10048: ("WSAEADDRINUSE", "Address already in use."),
    10049: ("WSAEADDRNOTAVAIL", "Cannot assign requested address."),
    10051: ("WSAENETUNREACH", "Network unreachable."),
    10054: ("WSAECONNRESET", "Connection reset by peer."),
    10060: ("WSAETIMEDOUT", "Connection attempt timed out."),
    10061: ("WSAECONNREFUSED", "Connection refused (port closed)."),
    10064: ("WSAEHOSTDOWN", "Host is down."),
    10065: ("WSAEHOSTUNREACH", "No route to host (Windows)."),
}


def _clear_screen():
    print("\033c", end="")


# TODO: Develop more detailed notice.
def consent():
    print(
        "WARNING: IMPORTANT NOTICE.\n\nPort scanning can be detected by the target and/or your ISP. Conducting scans without explicit authorization may "
        "result in violations of network use policies or be perceived as illegal activity. "
        "\nBefore continuing, do your research and understand the risks and responsibilities entailed. "
        "\nType YES to acknowledge that you understand and accept the full responsibility of running these scans."
    )

    ans = input()
    val = 0
    if ans == "YES":
        val = 1
    return val


def getHostname() -> str:
    print("Enter hostname (example.com)")
    while True:
        hostname = input("Hostname: ").strip()
        try:
            socket.getaddrinfo(hostname, None)
            return hostname
        except socket.gaierror as e:
            print("Error:", e.strerror)


def getPorts() -> Iterable[int]:
    print(
        "(1) Scan the most commonly used ports.\n"
        "(2) Scan a chosen range of ports.\n"
        "(3) Scan all logical ports.\n"
    )

    scanType = 0
    while scanType != 1 and scanType != 2 and scanType != 3:
        userInput = input("Input 1, 2, or 3: ")
        if userInput.isdecimal():
            scanType = int(userInput)

    match scanType:
        case 1:
            return commonPorts

        case 2:
            print(
                "Input the minimum (>= 0) and maximum (<= 65535) port values to be scanned: "
            )
            minPort = -1
            maxPort = 65536
            while minPort < 0:
                userInput = input("Min: ")
                if userInput.isdecimal():
                    minPort = int(userInput)
                else:
                    print("Please input a valid integer value.")

            while maxPort > 65535 and maxPort < minPort:
                userInput = input("Max: ")
                if userInput.isdecimal():
                    maxPort = int(userInput)
                else:
                    print("Please input a valid integer value.")

            return range(minPort, maxPort + 1)

        case 3:
            return range(0, 65536)

    raise Exception(f"Option {scanType} doesn't exist")


# TODO: Process using port.
def scanPorts(hostname: str, ports: Iterable[int]) -> list[tuple[str, int, int]]:

    def scanPort(ip: str, port: int) -> tuple[str, int, int]:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ack = s.connect_ex((ip, port))
        s.close()
        return (ip, port, ack)

    def loading_bar(completed: int, total: int, length: int = 40):
        percent = completed / total
        filled = int(length * percent)
        bar = "█" * filled + "░" * (length - filled)

        # Colors based on progress
        if percent < 0.5:
            color = "\033[93m"  # yellow
        elif percent < 1:
            color = "\033[94m"  # blue
        else:
            color = "\033[92m"  # green

        # Spinner animation frames
        spinner = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        spin_char = spinner[completed % len(spinner)]

        sys.stdout.write(
            f"\r{color}{spin_char} |{bar}| {percent*100:6.2f}% ({completed}/{total})\033[0m"
        )
        sys.stdout.flush()

    print(f"Scanning {hostname} ...")
    try:
        addr_info = socket.getaddrinfo(hostname, None)
    except socket.gaierror as e:
        print("Error:", e.strerror)
        sys.exit(1)

    ips = {s[4][0] for s in addr_info}
    print(f"IPs associated with {hostname}: {ips}")

    portCodes = []
    with ThreadPoolExecutor() as executor:
        futures = []
        for port in ports:
            for ip in ips:
                futures.append(executor.submit(scanPort, str(ip), port))

        completed = 0
        for future in as_completed(futures):
            portCodes.append(future.result())
            completed += 1
            loading_bar(completed, len(futures))
    return portCodes


def displayPortCodes(portCodes: list[tuple[str, int, int]]) -> None:
    portCodes.sort(key=lambda x: (x[0], x[1]))
    for ip, port, ackCode in portCodes:
        symbolic, desc = ACK_CODES.get(ackCode, ("UNKNOWN", "Unknown error."))

        if ackCode == 0:
            color = "\033[1;32m"  # Green = Success
            icon = "✔"
        elif ackCode in (111, 10061, 104, 10054):
            color = "\033[1;31m"  # Red = Refused/Reset
            icon = "✖"
        elif ackCode in (110, 10060):
            color = "\033[1;33m"  # Yellow = Timeout
            icon = "⏳"
        elif ackCode in (113, 101, 10065):
            color = "\033[1;35m"  # Magenta = Unreachable
            icon = "🚫"
        else:
            color = "\033[1;34m"  # Blue = Other/Unknown
            icon = "ℹ"

        print(f"{color}{icon} {ip}:{port:<5} | {symbolic} → {desc}\033[0m")


if __name__ == "__main__":
    if consent():
        _clear_screen()
        hostname = getHostname()
        ports = getPorts()

        _clear_screen()
        portCodes = scanPorts(hostname, ports)
        print()  # Separates loading bar from results
        displayPortCodes(portCodes)

    else:
        print("Exiting now.")
