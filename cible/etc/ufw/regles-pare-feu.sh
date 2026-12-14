#!/bin/bash
# Regles de pare-feu UFW - machine "cible"
#
# Ce n'est pas un fichier de configuration UFW copie depuis le systeme (les fichiers que
# UFW genere lui-meme, /etc/ufw/user.rules et autres, sont geres automatiquement et ne se
# redeploient pas tels quels d'une machine a l'autre). Ce script reproduit exactement les
# commandes executees sur "cible" pour obtenir l'etat verifie par "ufw status verbose".
#
# Principe : tout refuser en entree par defaut, n'autoriser que les services du
# laboratoire et les flux necessaires au mecanisme de reponse active.
#
# IMPORTANT : la regle pour 192.168.20.30 (splunk) est indispensable - c'est par ce port
# que /opt/soc/responder.py se connecte en SSH pour bannir une IP via iptables (voir
# splunk/opt/soc/responder.py). L'oublier casse le mini-SOAR.

sudo ufw default deny incoming
sudo ufw default allow outgoing

sudo ufw allow from 192.168.10.0/24 to any port 22 proto tcp     # SSH depuis Kali/VMnet2 (S2, S4)
sudo ufw allow from 192.168.20.0/24 to any port 22 proto tcp     # SSH depuis tout VMnet3 (gestion) : splunk
                                                                  # (pour responder.py) et le poste hote via
                                                                  # son adaptateur VMnet3. La regle plus etroite
                                                                  # (192.168.20.30 seul) bloquait par erreur le
                                                                  # SSH depuis le poste hote - corrige apres
                                                                  # l'avoir constate en pratique.
sudo ufw allow from 192.168.10.0/24 to any port 80 proto tcp     # Apache/DVWA (S3)
sudo ufw allow from 192.168.10.0/24 to any port 21 proto tcp     # FTP, controle (S6)
sudo ufw allow from 192.168.10.0/24 to any port 40000:40100 proto tcp   # FTP, plage passive

# Remarque : le ping (ICMP echo-request, utilise par S1) n'a pas besoin d'etre autorise
# explicitement - UFW l'autorise par defaut via /etc/ufw/before.rules. La syntaxe
# "ufw allow proto icmp" seule est d'ailleurs refusee ("Unsupported protocol 'icmp'") :
# proto n'est accepte par ufw qu'avec tcp/udp.

sudo ufw logging on
sudo ufw enable
