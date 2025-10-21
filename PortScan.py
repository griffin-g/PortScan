import sys
import socket
from datetime import datetime
import re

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

#TODO: Develop more detailed notice.
def consent():
    print("WARNING: IMPORTANT NOTICE.\n\nPort scanning can be detected by the target and/or your ISP. Conducting scans without explicit authorization may " \
    "result in violations of network use policies or be perceived as illegal activity. " \
    "\nBefore continuing, do your research and understand the risks and responsibilities entailed. " \
    "\nType YES to acknowledge that you understand and accept the full responsibility of running these scans.")

    ans = input()
    val = 0
    if (ans == "YES"):
        val = 1
    return val

def getParams():
    reg = re.compile(r"(?i)^(?:([a-z0-9-]+|\*)\.)?([a-z0-9-]{1,61})\.([a-z0-9]{2,7})$")
    valid = 0

    print("Enter hostname (example.com) without Scheme (http://) or trailing slashes")
    while (not valid):
        hostname = input("Hostname: ")

        # restrictive regex. Maybe switch to socket.getaddrinfo()
        if not re.fullmatch(reg, hostname):
            print("Invalid Hostname. Try again.")
        else:
            valid = 1
        
    print("(1) Scan the most commonly used ports.\n" \
    "(2) Scan a chosen range of ports.\n" \
    "(3) Scan all logical ports.")

    scanType = 0
    while (scanType != 1 and scanType != 2 and scanType != 3):
        scanType = input("Input 1, 2, or 3: ")
        if (scanType.isdecimal()):
            scanType = int(scanType)
    
    return hostname, scanType

def getRange():
    print("Input the minimum (>= 0) and maximum (<= 65535) port values to be scanned: ")
    minPort = -1
    maxPort = 65536
    while (minPort < 0):
        minPort = input("Min: ")
        if (minPort.isdecimal()):
            minPort = int(minPort)
        else:
            print("Please input a valid integer value.")
    
    while (maxPort > 65535 and maxPort < minPort):
        maxPort = input("Max: ")
        if (maxPort.isdecimal()):
            maxPort = int(maxPort)
        else:
            print("Please input a valid integer value.")
    if (minPort > maxPort):
        print("Error: Minimum value set is greater than maximum value.")
        sys.exit()
    return minPort, maxPort

#TODO: Threaded scanning
#TODO: Process using port. 
#TODO: Update user on scan progress 
def scan(hostname, scanType, minPort, maxPort):

    print(f"Scanning {hostname} ...")
    target = socket.gethostbyname(hostname)
    
    try:
        match scanType:
            case 1:

                for port in commonPorts:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    socket.setdefaulttimeout(1)
                    ack = s.connect_ex((target, port))
                    if ack == 0:
                        print(f"Port {port} is open")
                    s.close()
            case 2:
                for port in range(minPort, maxPort + 1):
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

                    ack = s.connect_ex((target, port))
                    if ack == 0:
                        print(f"Port {port} is open")
                    s.close()
                
            case 3:
                for port in range(0, 65536):
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    socket.setdefaulttimeout(1)

                    ack = s.connect_ex((target, port))
                    if ack == 0:
                        print(f"Port {port} is open")
                    s.close()

    except KeyboardInterrupt:
        print("\n\nKeyboard Interrupt! Exiting.")
        sys.exit()
    except socket.gaierror:
        print("\n\nHostname is invalid.")
        sys.exit()
    except socket.error:
        print("\n\nSocket error.")
        sys.exit()

if __name__ == "__main__":
    if consent():
        hostname, scanType = getParams()
        if (scanType == 2):
            minPort, maxPort = getRange()
        scan(hostname, scanType, minPort = 0, maxPort = 65535)
    else:
        print("Exiting now.")