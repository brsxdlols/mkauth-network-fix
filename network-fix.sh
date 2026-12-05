#!/usr/bin/env bash
set -uo pipefail
export LC_ALL=C
umask 077
echo "===================================================="
echo " BRUNO FONTES - NETWORK CONSULTING"
echo " MK-AUTH NETWORK FIX V1.4 - IPV4"
echo "===================================================="
RC=0
python3 - "$@" <<'PY' || RC=$?
import os, re, shutil, tempfile, subprocess, ipaddress, sys, socket
from pathlib import Path
from datetime import datetime

conf=Path('/etc/network/interfaces')
rules=Path('/etc/udev/rules.d/70-persistent-net.rules')
net=Path('/sys/class/net')
backup=None
changed=[]
created=[]
old=set()
obsolete=set()
active={}
status='ATENCAO - REVISAO MANUAL'
def check(ok,msg):
    if not ok:
        raise ValueError(msg)
def run(*args):
    return subprocess.check_output(args,universal_newlines=True).strip()
def names(items):
    return ', '.join(sorted(items)) or 'NENHUMA'
def snapshot():
    return (run('ip','-o','-4','addr','show','scope','global'),
            run('ip','-4','route','show','default'),
            {p.name:(p/'address').read_text().strip().lower() for p in net.iterdir()})
def atomic(path,data):
    fd,tmp=tempfile.mkstemp(prefix='.network-fix-',dir=str(path.parent))
    try:
        with os.fdopen(fd,'w') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        st=path.stat()
        os.chown(tmp,st.st_uid,st.st_gid)
        shutil.copystat(str(path),tmp)
        os.replace(tmp,str(path))
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
def main():
    global backup,old,obsolete,active,status
    check(os.geteuid()==0,'Execute como root.')
    check(not set(sys.argv[1:])-{'--audit'},'Argumento desconhecido.')
    check(conf.is_file() and not conf.is_symlink(),'Arquivo interfaces ausente ou link simbolico.')
    original=conf.read_text()
    check(not re.search(r'^[ \t]*source(?:-directory)?[ \t]+',original,re.M),'Arquivos externos: revisao manual.')
    check(not re.search(r'\\[ \t]*$',original,re.M),'Continuacao de linhas: revisao manual.')
    before=snapshot()
    addr,route,macs=before
    for line in addr.splitlines():
        p=line.split()
        n=p[1].split('@')[0]
        if re.fullmatch(r'eth\d+',n):
            active.setdefault(n,[]).append(p[3])
    configured=set(re.findall(r'^[ \t]*iface[ \t]+(eth\d+)[ \t]+inet[ \t]+',original,re.M))
    old=set(re.findall(r'^[ \t]*#+[ \t]*iface[ \t]+(eth\d+)[ \t]+inet[ \t]+',original,re.M))-configured
    obsolete=configured-set(macs)
    print('Interfaces existentes:',names(macs))
    print('Interfaces IPv4:',active)
    print('Obsoletas IPv4:',names(obsolete))
    check(len(active)==1,'Esperada uma unica Ethernet com IPv4.')
    n=next(iter(active))
    check(len(active[n])==1,'Multiplos IPv4: revisao manual.')
    check({x for x in macs if re.fullmatch(r'eth\d+',x)}=={n},'Multiplas Ethernet: revisao manual.')
    check((net/n/'device').exists(),'Interface sem dispositivo identificado.')
    check((net/n/'operstate').read_text().strip()=='up','Interface sem link ativo.')
    mac=macs[n]
    check(re.fullmatch(r'[0-9a-f]{2}(?::[0-9a-f]{2}){5}',mac) and mac!='00:00:00:00:00:00','MAC invalido.')
    check(n in configured,'Interface atual ausente na configuracao IPv4.')
    auto=set(run('ifquery','--list','--allow=auto').splitlines())
    check(n in auto,'Interface ativa nao automatica no boot.')
    cfg=dict(line.split(': ',1) for line in run('ifquery',n).splitlines() if ': ' in line)
    ip=cfg.get('address','')
    if '/' not in ip:
        ip+='/'+cfg.get('netmask','')
    check(str(ipaddress.IPv4Interface(ip))==active[n][0],'IPv4 configurado difere do atual.')
    m=re.fullmatch(r'default via (\S+) dev (\S+)(?: .*)?',route)
    check(m and m.group(2)==n and m.group(1)==cfg.get('gateway'),'Gateway divergente ou multiplas rotas default.')
    print('Interface/MAC/Gateway:',n,mac,m.group(1))
    check(rules.is_file() and not rules.is_symlink(),'UDEV legado ausente: revisao manual.')
    ro=rules.read_text()
    check('net.ifnames=0' in Path('/proc/cmdline').read_text().split(),'Nomenclatura legada nao confirmada.')
    check(Path('/lib/udev/rules.d/75-persistent-net-generator.rules').is_file(),'Gerador UDEV legado ausente.')
    pairs=[]
    for line in ro.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        a=re.search(r'ATTR\{address\}\s*==\s*"([^"]+)"',line)
        b=re.search(r'\bNAME\s*(?:=|:=)\s*"([^"]+)"',line)
        check(a and b,'Regra UDEV fora do padrao: revisao manual.')
        pairs.append((a.group(1).lower(),b.group(1)))
    check(not any((a==mac and b!=n) or (b==n and a!=mac) for a,b in pairs),'Conflito MAC/nome no UDEV.')
    check(pairs.count((mac,n))<=1,'Regra UDEV duplicada.')
    for folder in (Path('/etc/udev/rules.d'),Path('/run/udev/rules.d')):
        for p in folder.glob('*.rules'):
            if p==rules:
                continue
            for line in p.read_text().splitlines():
                if not line.lstrip().startswith('#') and re.search(r'\bNAME\s*(?:=|:=)\s*"',line):
                    raise ValueError('Regra adicional de nomenclatura: '+str(p))
    rn=ro
    if (mac,n) not in pairs:
        rn+='\n# Bruno Fontes - Network Consulting\nSUBSYSTEM=="net", ACTION=="add", DRIVERS=="?*", ATTR{address}=="'+mac+'", ATTR{dev_id}=="0x0", ATTR{type}=="1", KERNEL=="eth*", NAME="'+n+'"\n'
    result=[]
    comment=False
    for line in original.splitlines(True):
        t=line.strip()
        if not t or t.startswith('#'):
            result.append(line)
            continue
        p=t.split()
        if p[0]=='auto' or p[0].startswith('allow-'):
            comment=False
            targets=t.split('#',1)[0].split()[1:]
            if set(targets)&obsolete:
                # Do not disable an obsolete name if it also has IPv6 config.
                for target in set(targets)&obsolete:
                    check(not re.search(r'^[ \t]*iface[ \t]+'+re.escape(target)+r'[ \t]+(?!inet[ \t])',original,re.M),'Configuracao nao IPv4 na interface obsoleta.')
                result.append('# '+line)
                keep=[x for x in targets if x not in obsolete]
                if keep:
                    result.append(p[0]+' '+' '.join(keep)+'\n')
            else:
                result.append(line)
            continue
        if p[0]=='iface':
            check(len(p)>=4,'Diretiva iface invalida.')
            comment=p[1] in obsolete and p[2]=='inet'
        elif p[0] in ('mapping','source','source-directory'):
            check(False,'Diretiva complexa: revisao manual.')
        elif comment and not line[0].isspace():
            check(False,'Diretiva nao reconhecida: '+t)
        result.append('# '+line if comment else line)
    new=''.join(result)
    # Refuse dependencies on obsolete names in remaining active configuration.
    for line in new.splitlines():
        if line.strip() and not line.lstrip().startswith('#'):
            for target in obsolete:
                check(not re.search(r'(?<![\w.-])'+re.escape(target)+r'(?![\w.-])',line),'Referencia restante a '+target)
    print('Alteracao interfaces prevista:',new!=original)
    print('Regra UDEV prevista:',rn!=ro)
    if '--audit' in sys.argv[1:]:
        status='AUDITORIA - NENHUMA ALTERACAO'
        return
    if new!=original or rn!=ro:
        backup=Path(tempfile.mkdtemp(prefix='network-fix-v1.4-',dir='/root'))
        shutil.copy2(str(conf),str(backup/'interfaces'))
        shutil.copy2(str(rules),str(backup/'70-persistent-net.rules'))
        check(snapshot()==before and conf.read_text()==original and rules.read_text()==ro,'Configuracao mudou durante auditoria.')
        applied=[]
        try:
            if new!=original:
                atomic(conf,new)
                applied.append((conf,original))
            if rn!=ro:
                atomic(rules,rn)
                applied.append((rules,ro))
            current=set(run('ifquery','--list','--allow=auto').splitlines())
            check(n in current and not current&obsolete,'Interfaces de boot inconsistentes.')
            subprocess.check_call(['ifup','--no-act','--force','--verbose','-a'])
            check(snapshot()==before,'Estado de rede mudou durante validacao.')
        except BaseException:
            for p,data in reversed(applied):
                atomic(p,data)
            raise
        changed.extend(sorted(obsolete) if new!=original else [])
        if rn!=ro:
            created.append(n)
        status='CORRIGIDO COM SUCESSO'
    else:
        status='SEM PENDENCIAS'
try:
    main()
except Exception as e:
    print('[ATENCAO]',e)
    sys.exitcode=2
finally:
    print('\n===== RELATORIO FINAL IPV4 =====')
    print('Hostname:',socket.gethostname())
    print('Data:',datetime.now().strftime('%d/%m/%Y %H:%M:%S'))
    print('Interfaces IPv4:',active)
    print('Obsoletas detectadas:',names(obsolete))
    print('Comentadas nesta rodada:',names(changed))
    print('Ja comentadas antes (IPv4):',names(old))
    print('Total comentadas (IPv4):',names(old|set(changed)))
    print('Novas regras UDEV:',names(created))
    print('Backup:',backup or 'NAO NECESSARIO')
    print('STATUS:',status)
sys.exit(getattr(sys,'exitcode',0))
PY
warn() { [ "$RC" -ne 0 ] || RC=2; }
echo "===== INTERFACES E MAC ====="
ip -br link || warn
echo "===== IPV4 ====="
ip -4 addr show || warn
echo "===== ROTAS IPV4 ====="
ip -4 route show || warn
echo "===== INTERFACES AUTOMATICAS ====="
ifquery --list --allow=auto || warn
echo "===== SIMULACAO DO BOOT ====="
ifup --no-act --force --verbose -a || warn
echo "===== INICIALIZACAO ====="
ps -p 1 -o pid,comm,args
if [ "$(cat /proc/1/comm)" = systemd ]; then
    systemctl is-enabled networking.service || warn
else
    if [ -x /etc/init.d/networking ] && compgen -G '/etc/rcS.d/S*networking' >/dev/null; then
        echo "[OK] Networking SysVinit habilitado."
    else
        echo "[ATENCAO] Revisar networking no boot."
        warn
    fi
fi
echo "===== INITRAMFS ====="
INITRD="/boot/initrd.img-$(uname -r)"
if [ -f "$INITRD" ] && command -v lsinitramfs >/dev/null; then
    if LISTA=$(lsinitramfs "$INITRD"); then
        if printf '%s\n' "$LISTA" | grep -E 'persistent-net|net-name'; then
            echo "[ATENCAO] Revisar regras no initramfs."
            warn
        else
            echo "[INFO] Nenhuma regra correspondente listada."
        fi
    else
        warn
    fi
else
    echo "[INFO] Auditoria initramfs indisponivel."
    warn
fi
echo "===== CONFIGURACAO FINAL UDEV ====="
cat /etc/udev/rules.d/70-persistent-net.rules || warn
echo "===== CONFIGURACAO FINAL /etc/network/interfaces ====="
cat /etc/network/interfaces || warn
echo "===================================================="
if [ "$RC" -eq 0 ]; then
    echo " STATUS: AUDITORIA ESTATICA APROVADA"
else
    echo " STATUS: ATENCAO - REVISAO MANUAL"
fi
echo " RELOAD/RESTART/REBOOT/UDEV TRIGGER: NAO"
echo " INITRAMFS ALTERADO: NAO"
echo " TESTE REAL DE BOOT: NAO EXECUTADO"
echo "===================================================="
exit "$RC"
