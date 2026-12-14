# Script Zeek personnalise (sonde-nids) - /opt/zeek/share/zeek/site/labdetect.zeek
# Charge via @load dans /opt/zeek/share/zeek/site/local.zeek, puis "zeekctl deploy".
#
# Objectif : generer une notice Zeek (notice.log) quand un en-tete HTTP User-Agent
# contient le nom d'un outil d'attaque courant (sqlmap, nikto, hydra, nmap), ce qui
# permet de detecter S3 (sqlmap/nikto) independamment des signatures Suricata.
#
# Remarque (voir rapport, section Alertes/Difficultes) : apres un "zeekctl deploy" ou un
# redemarrage de Zeek, le lien symbolique /opt/zeek/logs/current pointe vers un nouveau
# repertoire. Un Universal Forwarder deja demarre peut ne pas detecter ce changement
# avant un "splunk restart" explicite - verifier si les logs Zeek cessent de remonter
# dans Splunk apres un redemarrage de Zeek.

@load base/frameworks/notice
@load base/protocols/http

module LabDetect;

export {
    redef enum Notice::Type += { Outil_Attaque_Web };
    const outils: pattern = /sqlmap|nikto|hydra|nmap/i &redef;
}

event http_header(c: connection, is_orig: bool, name: string, value: string)
    {
    if ( is_orig && name == "USER-AGENT" && outils in value )
        NOTICE([$note=Outil_Attaque_Web,
                $msg=fmt("User-Agent d'outil d'attaque : %s", value),
                $conn=c,
                $identifier=cat(c$id$orig_h, value)]);
    }
