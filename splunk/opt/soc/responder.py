#!/usr/bin/env python3
# responder.py - machine "splunk" (192.168.20.30)
#
# Mini-SOAR : interroge l'API REST de Splunk (port 8089) a la recherche d'alertes
# Wazuh de force brute SSH (regles 5710/5760, index hids_wazuh), puis bannit via
# iptables, par SSH, chaque source trouvee et pas deja traitee.
#
# Lance toutes les minutes par une tache cron (root) :
#   * * * * * /usr/bin/python3 /opt/soc/responder.py >> /var/log/soc-responder.log 2>&1
#
# Historique : la premiere version interrogeait la signature Suricata "LAB Rafale de
# connexions SSH" (seuil : 8 connexions/30 s). Cette signature ne s'est jamais declenchee
# en pratique, car fail2ban (local, sur cible, voir cible/etc/fail2ban/jail.local)
# bannit deja la source apres 3 echecs, bien avant ce seuil. La requete a donc ete
# reorientee vers l'alerte Wazuh, deja validee et plus rapide a se declencher
# (voir rapport, section "Reponse active").

import subprocess, requests, urllib3, time, os
urllib3.disable_warnings()

SPLUNK = "https://127.0.0.1:8089"
USER, PWD = "admin", "Admin#2026Lab"
TARGET = "soc@192.168.20.20"          # cible, toujours via son IP VMnet3 : splunk n'a pas d'interface sur VMnet2
KEY = "/root/.ssh/soc_key"
STATE = "/opt/soc/banned.txt"

SPL = ('search index=hids_wazuh (rule.id=5710 OR rule.id=5760) earliest=-5m '
       '| rename "data.srcip" as src_ip '
       '| stats count by src_ip | fields src_ip')

def splunk_bad_ips():
    r = requests.post(f"{SPLUNK}/services/search/jobs", auth=(USER, PWD),
                       data={"search": SPL, "exec_mode": "oneshot", "output_mode": "json"},
                       verify=False)
    return {row["src_ip"] for row in r.json().get("results", []) if "src_ip" in row}

def already(ip):
    return os.path.exists(STATE) and ip in open(STATE).read().split()

def ban(ip):
    cmd = (f"sudo iptables -C INPUT -s {ip} -j DROP 2>/dev/null || "
           f"sudo iptables -I INPUT -s {ip} -j DROP")
    subprocess.run(["ssh", "-i", KEY, TARGET, cmd], check=True)
    open(STATE, "a").write(ip + "\n")
    print(time.strftime("%F %T"), "BAN", ip)

for ip in splunk_bad_ips():
    if ip and not ip.startswith("192.168.20.") and not already(ip):
        ban(ip)
