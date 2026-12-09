import re
from collections import Counter

LOG_FILE = "sample_log/auth.log"
THRESHOLD = 3

failed_ips = Counter()

with open(LOG_FILE, "r") as file:
    for line in file:
        if "Failed password" in line:
            match = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)

            if match:
                ip = match.group(1)
                failed_ips[ip] += 1

print("\n===== SOC SECURITY LOG ANALYSIS =====")

if not failed_ips:
    print("No failed login attempts found.")

for ip, count in failed_ips.items():
    print(f"\nIP Address: {ip}")
    print(f"Failed Attempts: {count}")

    if count >= THRESHOLD:
        print("ALERT: Possible brute-force activity!")
    else:
        print("Status: Below alert threshold")

print("\n===== ANALYSIS COMPLETE =====")
