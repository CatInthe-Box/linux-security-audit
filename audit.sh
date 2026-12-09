#!/bin/bash

# =========================================
#   LINUX SECURITY AUDIT TOOL
#   Author: Shahzar Khan
#   GitHub: github.com/yourusername
#   Description: Automated security audit
# =========================================

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Report file
REPORT="reports/audit-$(date +%Y-%m-%d).txt"

# Function to print section headers
header() {
    echo ""
    echo -e "${BLUE}==============================${NC}"
    echo -e "${BLUE}  $1${NC}"
    echo -e "${BLUE}==============================${NC}"
}

# Function to print pass
pass() {
    echo -e "${GREEN}  [PASS] $1${NC}"
}

# Function to print warning
warn() {
    echo -e "${YELLOW}  [WARN] $1${NC}"
}

# Function to print fail
fail() {
    echo -e "${RED}  [FAIL] $1${NC}"
}

# ---- START AUDIT ----
clear
echo -e "${BLUE}"
echo "  ____  _____ ____ _   _ ____  ___ _______   __"
echo " / ___|| ____/ ___| | | |  _ \|_ _|_   _\ \ / /""
echo " \___ \|  _|| |   | | | | |_) || |  | |  \ V / "
echo "  ___) | |__| |___| |_| |  _ < | |  | |   | |  "
echo " |____/|_____\____|\___/|_| \_\___| |_|   |_|  "
echo ""
echo "        LINUX SECURITY AUDIT TOOL"
echo -e "${NC}"

echo "Starting audit at: $(date)"
echo "Running as: $(whoami)"
echo "Saving report to: $REPORT"

# Save to report
echo "SECURITY AUDIT REPORT" > $REPORT
echo "Date: $(date)" >> $REPORT
echo "Host: $(hostname)" >> $REPORT
echo "User: $(whoami)" >> $REPORT
echo "" >> $REPORT

# ---- 1. SYSTEM INFO ----
header "1. SYSTEM INFORMATION"
echo "  OS      : $(lsb_release -d | cut -d: -f2 | xargs)"
echo "  Kernel  : $(uname -r)"
echo "  Uptime  : $(uptime -p)"
echo "  Users   : $(who | wc -l) logged in"

# ---- 2. USER SECURITY ----
header "2. USER SECURITY"

# Check for users with empty passwords
EMPTY_PASS=$(sudo awk -F: '($2 == "") {print $1}' /etc/shadow 2>/dev/null)
if [ -z "$EMPTY_PASS" ]; then
    pass "No users with empty passwords"
else
    fail "Users with empty passwords: $EMPTY_PASS"
fi

# Check root login
ROOT_LOGIN=$(grep "^PermitRootLogin" /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
if [ "$ROOT_LOGIN" = "no" ]; then
    pass "Root SSH login is disabled"
else
    warn "Root SSH login may be enabled — check /etc/ssh/sshd_config"
fi

# Count sudo users
SUDO_USERS=$(grep -Po '^sudo.+:\K.*$' /etc/group 2>/dev/null)
echo -e "  ${YELLOW}Sudo users: $SUDO_USERS${NC}"

# ---- 3. NETWORK SECURITY ----
header "3. NETWORK & OPEN PORTS"

echo "  Open ports detected:"
PORTS=$(ss -tulpn | grep LISTEN)
if [ -z "$PORTS" ]; then
    pass "No open ports found"
else
    warn "Open ports found — review below:"
    ss -tulpn | grep LISTEN | awk '{print "    Port: "$5}'
fi

# Check firewall
UFW=$(sudo ufw status 2>/dev/null | grep "Status" | awk '{print $2}')
if [ "$UFW" = "active" ]; then
    pass "Firewall (UFW) is active"
else
    fail "Firewall (UFW) is NOT active — run: sudo ufw enable"
fi

# ---- 4. FAILED LOGINS (Hacker Detection!) ----
header "4. FAILED LOGIN ATTEMPTS (Hacker Detection)"

FAILED=$(grep "Failed password" /var/log/auth.log 2>/dev/null | wc -l)
if [ "$FAILED" -eq 0 ] 2>/dev/null; then
    pass "No failed login attempts found"
elif [ "$FAILED" -lt 10 ] 2>/dev/null; then
    warn "$FAILED failed login attempts found"
else
    fail "HIGH ALERT: $FAILED failed login attempts! Possible brute force attack!"
fi

# Last 5 failed attempts
echo "  Last failed attempts:"
grep "Failed password" /var/log/auth.log 2>/dev/null | tail -5 | \
    awk '{print "    "$1,$2,$3,"from",$13}' || \
    echo "    No auth log available in WSL"

# ---- 5. FILE PERMISSION CHECK ----
header "5. CRITICAL FILE PERMISSIONS"

# Check /etc/passwd
PASSWD_PERM=$(stat -c "%a" /etc/passwd)
if [ "$PASSWD_PERM" = "644" ]; then
    pass "/etc/passwd permissions OK (644)"
else
    fail "/etc/passwd permissions: $PASSWD_PERM (should be 644)"
fi

# Check /etc/shadow
SHADOW_PERM=$(stat -c "%a" /etc/shadow 2>/dev/null)
if [ "$SHADOW_PERM" = "640" ] || [ "$SHADOW_PERM" = "000" ]; then
    pass "/etc/shadow permissions OK"
else
    warn "/etc/shadow permissions: $SHADOW_PERM"
fi

# ---- 6. SUSPICIOUS PROCESSES ----
header "6. RUNNING PROCESSES CHECK"
echo "  Top 5 CPU consuming processes:"
ps aux --sort=-%cpu | head -6 | awk 'NR>1{print "    "$1,$2,$3"%",$11}'

# ---- 7. DISK & MEMORY ----
header "7. SYSTEM RESOURCES"

# Disk usage warning
DISK=$(df / | awk 'NR==2{print $5}' | tr -d '%')
if [ "$DISK" -lt 70 ]; then
    pass "Disk usage OK: $DISK%"
elif [ "$DISK" -lt 90 ]; then
    warn "Disk usage getting high: $DISK%"
else
    fail "CRITICAL: Disk usage at $DISK%!"
fi

# Memory
MEM=$(free | awk '/Mem/{printf("%.0f"), $3/$2*100}')
if [ "$MEM" -lt 80 ]; then
    pass "Memory usage OK: $MEM%"
else
    warn "Memory usage high: $MEM%"
fi

# ---- FINAL SUMMARY ----
header "AUDIT COMPLETE"
echo -e "  Report saved to: ${GREEN}$REPORT${NC}"
echo ""
echo -e "${YELLOW}  NEXT STEPS:${NC}"
echo "  1. Review all [WARN] and [FAIL] items above"
echo "  2. Enable firewall: sudo ufw enable"
echo "  3. Keep system updated: sudo apt update && sudo apt upgrade"
echo ""
echo -e "${BLUE}  Audit completed at: $(date)${NC}"
echo ""

# Save summary to report
echo "Audit completed at: $(date)" >> $REPORT
echo "Review warnings and failures above" >> $REPORT
