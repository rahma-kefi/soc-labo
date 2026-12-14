# Dossier de configuration - SOC de laboratoire (lot L2)

Projet "Mise en place d'un SOC de laboratoire" - module Cybersecurite, 3 INFO,
ENICarthage, 2026/2027. Equipe : Rahma KEFI, Wiem Tamboura, Ahmed Yassin Laabidi.

Ce dossier regroupe, commentes, les fichiers de configuration reels des 5 machines du
laboratoire. Il complete le rapport technique (L1) : le rapport explique le
raisonnement et les resultats, ce dossier donne la matiere brute pour reconstruire
l'installation. Se referer au rapport pour la description complete de l'architecture,
des scenarios d'attaque (lot 6) et des resultats observes.

## Architecture et adressage

| Machine      | Role                                      | VMnet2 (192.168.10.0/24) | VMnet3 (192.168.20.0/24) |
| ------------ | ------------------------------------------ | ------------------------- | ------------------------- |
| kali         | Attaquant                                   | 192.168.10.10              | -                          |
| cible        | Cible (SSH, Apache, DVWA, agent Wazuh)      | 192.168.10.20              | 192.168.20.20              |
| sonde-nids   | Capture (Suricata, Zeek) + UF Splunk        | ens37, promiscuous, sans IP| ens38, avec IP             |
| wazuh-manager| Manager Wazuh + UF Splunk                   | -                          | 192.168.20.x (management)  |
| splunk       | Indexeur/recherche Splunk + Grafana          | -                          | 192.168.20.30               |

VMnet2 = reseau d'attaque/capture (host-only, sans adaptateur hote). VMnet3 = reseau
de management (host-only avec adaptateur hote ; c'est par la que l'hote accede a
Splunk et Grafana).

## Arborescence de ce dossier

Chaque fichier est place a l'emplacement reel qu'il occupe sur sa machine (chemin
relatif a la racine du systeme de fichiers de cette machine) :

```
cible/
  etc/netplan/00-installer-config.yaml      configuration reseau (2 interfaces)
  etc/fail2ban/jail.local                   reponse locale : ban SSH et FTP apres 3 echecs
  etc/sudoers.d/soc-iptables                autorise le script responder.py (SSH) a executer iptables sans mot de passe
  etc/vsftpd.conf.snippet                   service FTP (S6) : extrait des directives modifiees
  etc/ufw/regles-pare-feu.sh                pare-feu : commandes UFW executees (deny par defaut + exceptions)

sonde-nids/
  etc/systemd/system/sonde-promisc.service  mode promiscuous sur l'interface de capture
  etc/suricata/rules/local.rules            8 regles locales Suricata (lab)
  etc/suricata/suricata.yaml.snippet        extrait : ajout de local.rules
  opt/zeek/share/zeek/site/labdetect.zeek   script Zeek personnalise (detection outils web)
  opt/splunkforwarder/etc/system/local/
    inputs.conf                             collecte Suricata (eve.json) + Zeek (*.log)

wazuh-manager/
  var/ossec/etc/rules/local_rules.xml       3 regles locales Wazuh (100001-100003)
  var/ossec/etc/ossec.conf.snippet          extrait : bloc <syscheck> (FIM)
  opt/splunkforwarder/etc/system/local/
    inputs.conf                             collecte des alertes Wazuh (alerts.json)

splunk/
  etc/system/local/
    props.conf                              extraction des champs JSON (3 sourcetypes)
    savedsearches.conf                      10 recherches enregistrees + 5 alertes planifiees
  opt/soc/responder.py                      mini-SOAR : bannit via iptables (SSH) les sources
                                             detectees en force brute SSH par Wazuh (cron, 1 min)

grafana/
  grafana-soc-vue-ensemble.json             tableau de bord "SOC - Vue d'ensemble"
  grafana-soc-nids.json                     tableau de bord "NIDS (Suricata et Zeek)"
  grafana-soc-hids.json                     tableau de bord "HIDS (Wazuh)"
```

## Remarques importantes

- **Fichiers `.snippet`** (`suricata.yaml.snippet`, `ossec.conf.snippet`) : ce sont des
  **extraits** des fichiers reels, limites a la section modifiee par rapport a
  l'installation par defaut. Les fichiers complets font plusieurs centaines de lignes
  de parametres par defaut non pertinents ; les reproduire entierement n'aurait pas
  ajoute d'information.
- **`savedsearches.conf`** est une reconstitution fidele des 5 alertes et des 10
  recherches enregistrees, telles que decrites et validees dans le rapport technique
  (noms, champs, logique de correlation, planification cron). Il n'a pas ete recopie
  octet pour octet depuis la machine `splunk`. Avant un depot ou une demonstration ou
  la correspondance exacte serait verifiee, il est recommande de le comparer (ou de le
  remplacer) avec le fichier reel : `/opt/splunk/etc/system/local/savedsearches.conf`.
- Les mots de passe et noms de comptes du laboratoire (`victime`/`password123`,
  `admin`/`Admin#2026Lab`, etc.) ne sont pas reproduits ici : ce sont des identifiants
  de laboratoire isole, documentes separement et non necessaires pour comprendre la
  configuration. Le mot de passe Splunk figurant en clair dans `responder.py` est le
  meme identifiant de laboratoire isole ; a remplacer par une variable d'environnement
  ou un fichier de credentials avant toute reutilisation hors laboratoire.
- **`cible/etc/sudoers.d/soc-iptables`** est une reconstitution (voir l'avertissement en
  tete du fichier) : a verifier ou remplacer par le fichier reel avant depot final.
- **Chaine de reponse active** : `responder.py` (sur `splunk`) est lance chaque minute
  par une tache cron (root), interroge Splunk pour les alertes Wazuh de force brute SSH,
  puis se connecte en SSH (cle dediee `/root/.ssh/soc_key`, non fournie ici) sur `cible`
  pour y ajouter une regle `iptables DROP`. Cette cle doit etre generee et sa cle publique
  ajoutee a `~soc/.ssh/authorized_keys` sur `cible` ; ce dossier ne contient pas de cles
  privees. En parallele, `cible/etc/fail2ban/jail.local` assure une reponse locale
  independante (voir rapport, section "Reponse active").
- **Service FTP (S6)** : vsftpd (compte `victime`, reutilise de SSH), detecte sur les
  trois couches comme SSH/HTTP - fail2ban (jail `vsftpd`), Suricata (sid 1000008, dans
  `local.rules`) et Wazuh (regle integree 5503 "PAM: User login failed", aucune regle
  locale necessaire). Voir rapport, section 7, scenario S6.
- **Pare-feu** : `cible/etc/ufw/regles-pare-feu.sh` reproduit les commandes UFW executees
  (pas les fichiers generes par UFW lui-meme, qui ne sont pas portables tels quels). Une
  regle autorise explicitement `splunk` (192.168.20.30) en SSH : elle est necessaire au
  bon fonctionnement de `responder.py`.
- Les 3 fichiers JSON Grafana sont les modeles complets des tableaux de bord
  (Dashboard settings > JSON Model), importables tels quels dans une instance Grafana
  disposant du plugin Infinity et d'une source de donnees pointant vers l'API REST de
  Splunk (port 8089).

## Pour aller plus loin

- Rapport technique complet (architecture, scenarios d'attaque, resultats, registre
  des tests, difficultes rencontrees) : voir le document associe (lot L1).
- Les scenarios d'attaque (lot 6) sont lances depuis `kali` ; aucun fichier de
  configuration specifique n'y est associe (outils standard : nmap, hydra, nikto,
  sqlmap, hping3).
