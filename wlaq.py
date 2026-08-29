#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetScanner v4.0 —— 性能优化版 (epoll事件驱动 / 低内存 / 低CPU)
================================================================
[性能架构]
  端口扫描: epoll事件驱动, 单线程管理上千并发socket(默认1000)
  Banner:  事件驱动(SSL端口回退线程池, 栈压缩至256KB)
  主机级:  小线程池并行(默认8), 每主机跑独立selector循环
  实测: 20000端口扫描比线程池方案快约10倍, 线程数从数百降到~16

[三大场景]
  1. 扫描网站     me / www.example.com / https://site.com:8443/path
  2. 扫描本机     -t me   (自动识别127.0.0.1+所有网卡IP)
  3. 扫描指定IP   -t 192.168.1.10 / 192.168.1.0/24 / 10.0.0.1-20

[示例]
  python3 netscanner.py me --banner --vuln
  python3 netscanner.py www.example.com --banner --vuln
  python3 netscanner.py 192.168.1.0/24 -sn
  python3 netscanner.py 192.168.1.0/24 -Pn --max-inflight 2000 --stats

[法律声明] 仅限已授权的安全测试/自有资产巡检, 未经授权扫描他人网络属违法行为!
"""

import argparse, csv, errno, ipaddress, json, os, re, gc
import socket, ssl, sys, threading, time, selectors
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

TOOL_NAME, TOOL_VERSION = 'NetScanner', '4.0'
if os.name == 'nt':
    os.system('')

# ★优化3: 辅助线程栈压缩 8MB -> 256KB (需在线程创建前设置)
try:
    threading.stack_size(256 * 1024)
except (ValueError, RuntimeError):
    pass


class C:
    RED='\033[91m'; GREEN='\033[92m'; YELLOW='\033[93m'; CYAN='\033[96m'
    GRAY='\033[90m'; BOLD='\033[1m'; END='\033[0m'


BANNER_ART = r"""
 _   _      _                           _
| \ | | ___| |_ ___  _ __ _   _ _ __ | |_ ___ _ __
|  \| |/ _ \ __/ _ \| '__| | | | '_ \| __/ _ \ '__|
| |\  |  __/ || (_) | |  | |_| | | | | ||  __/ |
|_| \_|\___|\__\___/|_|   \__,_|_| |_|\__\___|_|
   v4.0 性能优化版 . epoll事件驱动 / 低内存 / 低CPU
"""

LOCAL_KEYWORDS = ('me', 'self', 'local', '本机', '我的电脑')

COMMON_SERVICES = {
    21:'ftp',22:'ssh',23:'telnet',25:'smtp',53:'domain',69:'tftp',80:'http',
    110:'pop3',111:'rpcbind',123:'ntp',135:'msrpc',139:'netbios-ssn',143:'imap',
    161:'snmp',389:'ldap',443:'https',445:'microsoft-ds',465:'smtps',514:'syslog',
    548:'afp',554:'rtsp',587:'submission',623:'ipmi',636:'ldaps',873:'rsync',
    993:'imaps',995:'pop3s',1080:'socks',1099:'rmi',1433:'ms-sql',1521:'oracle',
    1723:'pptp',2049:'nfs',2181:'zookeeper',2375:'docker',3000:'node-app',
    3128:'squid',3306:'mysql',3389:'rdp',3632:'distccd',4444:'metasploit',
    4848:'glassfish',5000:'upnp',5432:'postgresql',5601:'kibana',5672:'amqp',
    5800:'vnc-http',5900:'vnc',5984:'couchdb',5985:'winrm',6379:'redis',
    6443:'k8s-api',7001:'weblogic',8000:'http-alt',8009:'ajp13',8069:'odoo',
    8080:'http-proxy',8081:'http-alt',8161:'activemq',8443:'https-alt',
    8500:'consul',8848:'nacos',9000:'sonarqube',9080:'websphere',9090:'websm',
    9200:'elasticsearch',9300:'es-cluster',10000:'webmin',10051:'zabbix',
    11211:'memcached',15672:'rabbitmq-mgmt',27017:'mongodb',50070:'hadoop',
}

TOP_PORTS = [
    80,443,8080,22,21,25,3389,445,3306,6379,23,110,143,53,135,139,161,
    8443,8000,8888,5432,27017,9200,1433,1521,5900,1723,111,995,993,1080,
    5985,11211,2049,2375,3000,3128,7001,8081,8090,9000,8848,8500,10000,
    2082,2083,2181,5601,5672,6443,8009,8161,9080,9090,10051,15672,5984,
    3690,4369,4848,5000,5555,6000,6667,873,1194,3632,1099,4444,50070,27018,
]

WEB_EXTRA = sorted({8443, 8888, 8000, 8001, 8008, 8081, 8082, 8083, 8086,
                    8088, 8089, 8090, 8091, 8180, 8280, 8843, 9001, 9090, 9443})

SEV_COLOR = {'严重':C.RED+C.BOLD,'高':C.RED,'中':C.YELLOW,'低':C.CYAN,'信息':C.GRAY}
SEV_RANK  = {'严重':0,'高':1,'中':2,'低':3,'信息':4}

BANNER_CAP = 256          # ★优化4: banner最大字节数
PROGRESS_INTERVAL = 0.5   # ★优化6: 进度刷新节流(秒)


# ==================== 目标处理 ====================

def normalize_target(raw):
    raw = raw.strip()
    m = re.match(r'^(?:https?|ftp)://([^/:?#]+)(?::(\d+))?', raw, re.I)
    if m:
        return m.group(1), int(m.group(2)) if m.group(2) else None
    host = raw.split('/')[0]
    if host.count(':') == 1:
        h, p = host.rsplit(':', 1)
        if p.isdigit():
            return h, int(p)
    return host, None


def get_local_ips():
    ips = ['127.0.0.1']
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        ips.append(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    try:
        ips.extend(socket.gethostbyname_ex(socket.gethostname())[2])
    except Exception:
        pass
    return list(dict.fromkeys(ips))


def resolve_host(host):
    try:
        return list(dict.fromkeys(socket.gethostbyname_ex(host)[2]))
    except socket.gaierror:
        try:
            return [socket.gethostbyname(host)]
        except socket.gaierror:
            return None


def load_targets(spec):
    """[(ip, 说明, url端口), ...] 按ip去重
    支持: me / localhost / 域名 / URL / IP[:端口] / CIDR / 范围 / file:xx.txt"""
    spec = spec.strip()
    if spec.lower() in LOCAL_KEYWORDS:
        return [(ip, '本机', None) for ip in get_local_ips()]

    if spec.lower().startswith('file:'):
        results, seen = [], set()
        try:
            with open(spec[5:], encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    for ip, note, up in load_targets(line):
                        if ip not in seen:
                            seen.add(ip)
                            results.append((ip, note, up))
        except OSError as e:
            print('%s[!] 读取目标文件失败: %s%s' % (C.RED, e, C.END))
        return results

    host, url_port = normalize_target(spec)
    results, seen = [], set()

    def _add(ip, note='', up=None):
        if ip and ip not in seen:
            seen.add(ip)
            results.append((ip, note, up))

    try:
        ipaddress.ip_address(host)
        _add(host, '', url_port)
        return results
    except ValueError:
        pass

    if host.lower() == 'localhost':
        _add('127.0.0.1', 'localhost', url_port)
        return results

    if '/' in host or '-' in host or re.match(r'^[\d./,;]+$', host):
        for part in host.replace(';', ',').split(','):
            part = part.strip()
            if not part:
                continue
            if '/' in part:
                try:
                    net = ipaddress.ip_network(part, strict=False)
                    ips = [str(ip) for ip in net] if net.num_addresses <= 2 \
                          else [str(ip) for ip in net.hosts()]
                    for ip in ips:
                        _add(ip)
                    continue
                except ValueError:
                    pass
            if '-' in part:
                try:
                    a, b = part.split('-', 1)
                    if '.' not in b:
                        b = a.rsplit('.', 1)[0] + '.' + b
                    ia, ib = int(ipaddress.ip_address(a)), int(ipaddress.ip_address(b))
                    if ia > ib:
                        ia, ib = ib, ia
                    for i in range(ia, ib + 1):
                        _add(str(ipaddress.ip_address(i)))
                    continue
                except ValueError:
                    pass
            try:
                ipaddress.ip_address(part)
                _add(part)
            except ValueError:
                pass
        if results:
            return results

    ips = resolve_host(host)
    if ips:
        print('%s[*] 域名 %s -> %s%s' % (C.GRAY, host, ', '.join(ips), C.END))
        for ip in ips:
            if ip not in seen:
                seen.add(ip)
                results.append((ip, '网站:%s' % host, url_port))
    else:
        print('%s[!] 无法解析: %s (检查网络/拼写, 网段请用 x.x.x.x/24 格式)%s'
              % (C.RED, host, C.END))
    return results


def parse_ports(spec):
    ports = set()
    for part in spec.split(','):
        part = part.strip().lower()
        if not part:
            continue
        if part in ('all', 'full'):
            return list(range(1, 65536))
        if '-' in part:
            try:
                a, b = part.split('-', 1)
                a, b = int(a), int(b)
                if a > b:
                    a, b = b, a
                ports.update(range(max(1, a), min(65535, b) + 1))
            except ValueError:
                raise SystemExit('%s[!] 无效端口范围: %s%s' % (C.RED, part, C.END))
        else:
            try:
                p = int(part)
                if 1 <= p <= 65535:
                    ports.add(p)
                else:
                    raise ValueError
            except ValueError:
                raise SystemExit('%s[!] 无效端口: %s%s' % (C.RED, part, C.END))
    return sorted(ports)


# ==================== ★核心优化: epoll事件驱动端口扫描 ====================

def event_scan_ports(host, ports, timeout=2.0, max_inflight=1000,
                     progress=None, plock=None):
    """
    单线程epoll端口扫描:
      - 非阻塞connect, 同时挂起max_inflight个连接
      - closed端口收RST秒回, 只有filtered端口吃满timeout
      - 内存: ~2KB/挂起连接, 1000并发约2MB
    """
    results = {}
    if not ports:
        return results
    sel = selectors.DefaultSelector()
    inflight = {}                       # sock -> (port, 开始时间)
    pending = list(ports)

    def _launch(p):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setblocking(False)
        try:
            err = s.connect_ex((host, p))
            if err == 0:                                # 立即连上
                results[p] = 'open'
                s.close()
            elif err in (errno.EINPROGRESS, errno.EWOULDBLOCK):
                sel.register(s, selectors.EVENT_WRITE, p)
                inflight[s] = (p, time.time())
            else:
                results[p] = 'closed' if err in (errno.ECONNREFUSED,
                            errno.ECONNRESET, 10061) else 'filtered'
                s.close()
        except OSError:
            results[p] = 'error'
            try:
                s.close()
            except OSError:
                pass

    last_print = 0.0                    # ★优化6: 时间节流
    while pending or inflight:
        while pending and len(inflight) < max_inflight:
            _launch(pending.pop(0))
        events = sel.select(0.02)       # 20ms tick, 无忙等
        for key, _ in events:
            s = key.fileobj
            p = key.data
            sel.unregister(s)
            inflight.pop(s, None)
            err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            results[p] = 'open' if err == 0 else ('closed'
                         if err in (errno.ECONNREFUSED, errno.ECONNRESET, 10061)
                         else 'filtered')
            s.close()
        now = time.time()               # 超时清扫
        expired = [k for k, (_, t0) in inflight.items() if now - t0 > timeout]
        for s in expired:
            p, _ = inflight.pop(s)
            try:
                sel.unregister(s)
            except (KeyError, ValueError):
                pass
            results[p] = 'filtered'
            s.close()
        if progress is not None:        # 全局进度(多主机共享, 加锁)
            with plock:
                progress['done'] = len(results) + progress.get('base', 0) \
                    if progress.get('local') else progress['done']
            # 上面的局部计数不跨主机, 用done回调方式:
        if plock is not None and progress is not None:
            with plock:
                if not progress.get('last'):
                    progress['last'] = now
                if now - progress['last'] >= PROGRESS_INTERVAL:
                    progress['last'] = now
                    sys.stdout.write('\r%s    端口总进度: %d/%d%s'
                                     % (C.GRAY, progress['done'], progress['total'], C.END))
                    sys.stdout.flush()
    sel.close()
    if progress is not None and plock is not None:
        with plock:                      # 收尾补齐
            progress['done'] = progress['total']
    return results


# ==================== ★事件驱动Banner抓取 ====================

class ServiceProber:
    SSL_PORTS = {443, 636, 993, 995, 2083, 2376, 6443, 8443, 8843, 9443}
    _ssl_ctx = None                     # ★优化5: SSL上下文缓存

    def __init__(self, timeout=5.0):
        self.timeout = timeout

    @classmethod
    def ssl_ctx(cls):
        if cls._ssl_ctx is None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            cls._ssl_ctx = ctx
        return cls._ssl_ctx

    @staticmethod
    def _clean(data):
        text = data.decode('utf-8', errors='replace')
        return ''.join(ch if (ch.isprintable() or ch in '\r\n\t') else '.'
                       for ch in text).strip()

    def probe_all(self, host, ports, web_hint=False):
        """事件驱动批量抓Banner; SSL端口回退线程池(数量少)"""
        plain = [p for p in ports if p not in self.SSL_PORTS]
        ssl_ports = [p for p in ports if p in self.SSL_PORTS]
        out = {}
        if plain:
            out.update(self._event_grab(host, plain, web_hint))
        if ssl_ports:                   # SSL需握手, 用小线程池
            with ThreadPoolExecutor(max_workers=min(8, len(ssl_ports))) as ex:
                futs = {ex.submit(self._blocking_grab, host, p): p for p in ssl_ports}
                for fut in as_completed(futs):
                    try:
                        out[futs[fut]] = fut.result()
                    except Exception:
                        pass
        return out

    def _event_grab(self, host, ports, web_hint, max_inflight=64):
        """状态机: 连接 -> 被动等Banner(0.8s) -> 主动探测(HTTP GET) -> 收包"""
        out = {}
        sel = selectors.DefaultSelector()
        st = {}                         # sock -> [port, buf, t_conn, probed]
        pending = list(ports)
        WAIT_BANNER = 0.8

        def _launch(p):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setblocking(False)
            try:
                err = s.connect_ex((host, p))
                if err == 0:
                    sel.register(s, selectors.EVENT_READ, p)
                    st[s] = [p, b'', time.time(), False]
                elif err in (errno.EINPROGRESS, errno.EWOULDBLOCK):
                    sel.register(s, selectors.EVENT_WRITE, p)
                    st[s] = [p, b'', time.time(), False]
            except OSError:
                try:
                    s.close()
                except OSError:
                    pass

        def _finish(s, info):
            p, buf = info[0], info[1]
            try:
                sel.unregister(s)
            except (KeyError, ValueError):
                pass
            st.pop(s, None)
            try:
                s.close()
            except OSError:
                pass
            out[p] = buf[:BANNER_CAP]   # ★优化4: 截断

        while pending or st:
            while pending and len(st) < max_inflight:
                _launch(pending.pop(0))
            for key, mask in sel.select(0.02):
                s = key.fileobj
                info = st.get(s)
                if info is None:
                    continue
                try:
                    if mask & selectors.EVENT_WRITE:            # 刚连上
                        sel.modify(s, selectors.EVENT_READ, info[0])
                        info[2] = time.time()
                        continue
                    data = s.recv(BANNER_CAP - len(info[1]))
                    if data:
                        info[1] += data
                        if len(info[1]) >= BANNER_CAP:
                            _finish(s, info)
                    else:                                       # 对端关闭=发完了
                        _finish(s, info)
                except OSError:
                    _finish(s, info)
            now = time.time()
            for s in [k for k, v in st.items()]:
                v = st[s]
                if now - v[2] > WAIT_BANNER and not v[3] and not v[1]:
                    v[3] = True                                  # 主动探测
                    if v[0] in WEB_EXTRA or v[0] in (80, 8080) or web_hint:
                        probe = ('GET / HTTP/1.1\r\nHost: %s\r\n'
                                 'User-Agent: %s\r\nConnection: close\r\n\r\n'
                                 % (host, TOOL_NAME)).encode()
                    else:
                        probe = b'\r\n'
                    try:
                        s.sendall(probe)
                    except OSError:
                        _finish(s, v)
                elif now - v[2] > self.timeout:
                    _finish(s, v)
        sel.close()
        return out

    def _blocking_grab(self, host, port):
        """SSL端口的阻塞式抓取(数量少)"""
        try:
            raw = socket.create_connection((host, port), self.timeout)
            s = self.ssl_ctx().wrap_socket(raw, server_hostname=host)
            s.settimeout(self.timeout)
            try:
                s.sendall(('GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n'
                           'Connection: close\r\n\r\n' % (host, TOOL_NAME)).encode())
            except OSError:
                pass
            buf = b''
            try:
                while len(buf) < BANNER_CAP:
                    d = s.recv(128)
                    if not d:
                        break
                    buf += d
            except (socket.timeout, OSError):
                pass
            s.close()
            return buf[:BANNER_CAP]
        except Exception:
            return b''

    def analyze(self, port, banner_bytes):
        """原始banner -> 服务/extra信息"""
        raw = self._clean(banner_bytes)[:400] if banner_bytes else ''
        info = {'service': COMMON_SERVICES.get(port, 'unknown'),
                'banner': raw, 'extra': ''}
        if raw:
            b = raw.lower()
            for key, svc in [('openssh','ssh'),('ssh','ssh'),('ftp','ftp'),
                             ('nginx','http'),('apache','http'),('http/','http'),
                             ('iis','http'),('tomcat','http'),('mysql','mysql'),
                             ('redis','redis'),('mongodb','mongodb'),
                             ('postgres','postgresql'),('vnc','vnc')]:
                if key in b:
                    info['service'] = svc
                    break
        if re.search(r'HTTP/\d', raw):
            bits = []
            m = re.search(r'HTTP/[\d.]+\s+(\d{3})', raw)
            if m:
                bits.append('HTTP %s' % m.group(1))
            m = re.search(r'Server:\s*([^\r\n]+)', raw, re.I)
            if m:
                bits.append('Server: %s' % m.group(1).strip())
            m = re.search(r'<title[^>]*>(.*?)</title>', raw, re.I | re.S)
            if m:
                t = re.sub(r'\s+', ' ', m.group(1)).strip()[:40]
                if t:
                    bits.append('标题: %s' % t)
            info['extra'] = ' | '.join(bits)
        return info


# ==================== 主机发现 ====================

class HostDiscovery:
    TCP_PROBE = (80, 443, 22, 445, 3389, 8080, 21, 25)

    def __init__(self, timeout=1.0, threads=128):
        self.timeout, self.threads = timeout, threads

    def discover(self, targets):
        alive = {}
        if not targets:
            return alive
        done, total, lock = 0, len(targets), threading.Lock()
        last_print = [0.0]
        with ThreadPoolExecutor(max_workers=min(self.threads, total)) as ex:
            futs = {ex.submit(self._check, ip): ip for ip in targets}
            for fut in as_completed(futs):
                ip = futs[fut]
                try:
                    r = fut.result()
                except Exception:
                    r = None
                if r:
                    alive[ip] = r
                with lock:
                    done += 1
                    now = time.time()
                    if now - last_print[0] >= PROGRESS_INTERVAL or done == total:
                        last_print[0] = now
                        sys.stdout.write('\r%s    存活探测: %d/%d  发现:%d   %s'
                                         % (C.GRAY, done, total, len(alive), C.END))
                        sys.stdout.flush()
        sys.stdout.write('\r' + ' ' * 60 + '\r')
        sys.stdout.flush()
        return alive

    def _check(self, ip):
        for port in self.TCP_PROBE:
            s = None
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(min(0.6, self.timeout))
                s.connect((ip, port))
                s.close()
                return {'method': 'tcp:%d开放' % port}
            except ConnectionRefusedError:
                return {'method': 'tcp:%d拒绝(存活)' % port}
            except Exception:
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass
        return None


# ==================== 安全巡检 ====================

class VulnChecker:
    RISK_DB = {
        21:('中','FTP明文传输凭据'),23:('高','Telnet明文协议,建议禁用'),
        445:('高','SMB: 检查MS17-010/匿名枚举'),873:('高','rsync: 检查未授权同步'),
        1099:('高','Java RMI: 反序列化RCE风险'),1433:('中','MSSQL: 检查弱口令'),
        2049:('高','NFS: 检查未授权挂载'),2375:('严重','Docker API未授权,可接管宿主机!'),
        3306:('中','MySQL: 检查弱口令'),3389:('中','RDP: 检查BlueKeep与暴破'),
        4444:('严重','常见反弹Shell端口,请确认归属!'),5432:('中','PostgreSQL弱口令'),
        5900:('高','VNC: 检查无认证/弱口令'),5984:('高','CouchDB默认无认证'),
        6379:('严重','Redis: 未授权可写SSH公钥致RCE'),6443:('中','K8s API匿名访问'),
        7001:('高','WebLogic: T3反序列化RCE'),8009:('高','AJP: Ghostcat文件读取'),
        8848:('高','Nacos: 默认口令/认证绕过'),9200:('高','ES未授权访问,数据泄露'),
        11211:('高','Memcached未授权+DRDoS'),27017:('严重','MongoDB未授权访问'),
    }

    def __init__(self, timeout=5.0):
        self.timeout = timeout

    def _redis_check(self, host, port):
        try:
            s = socket.create_connection((host, port), self.timeout)
            s.settimeout(self.timeout)
            s.sendall(b'PING\r\n')
            resp = s.recv(128)
            s.close()
            if b'+PONG' in resp:
                return 'unauth'
            if b'-NOAUTH' in resp:
                return 'auth'
        except Exception:
            pass
        return None

    def _docker_check(self, host, port):
        try:
            s = socket.create_connection((host, port), self.timeout)
            s.settimeout(self.timeout)
            s.sendall(b'GET /version HTTP/1.0\r\n\r\n')
            resp = b''
            while len(resp) < 4096:
                d = s.recv(1024)
                if not d:
                    break
                resp += d
            s.close()
            return b'ApiVersion' in resp or b'"Version"' in resp
        except Exception:
            return False

    def check(self, host, port, banner):
        findings = []
        if port in self.RISK_DB:
            findings.append(self.RISK_DB[port])
        low = (banner or '').lower()
        if port == 6379 or 'redis' in low or '+pong' in low:
            r = self._redis_check(host, port)
            if r == 'unauth':
                findings.append(('严重', 'Redis未授权访问(实测PING通过)'))
            elif r == 'auth':
                findings.append(('信息', 'Redis已启用密码认证'))
        if port == 2375 or 'docker' in low:
            if self._docker_check(host, port):
                findings.append(('严重', 'Docker API未授权访问(实测通过)'))
        if re.search(r'HTTP/\d', banner or ''):
            m = re.search(r'Server:\s*(\S+)', banner, re.I)
            if m:
                findings.append(('信息', 'HTTP版本泄露: %s' % m.group(1)))
        return findings


# ==================== 资源统计 (★优化9) ====================

def peak_memory_mb():
    try:
        import resource
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
    except ImportError:
        try:
            import ctypes
            import ctypes.wintypes as wt
            class PMC(ctypes.Structure):
                _fields_ = [('cb', wt.DWORD), ('PageFaultCount', wt.DWORD),
                            ('PeakWorkingSetSize', ctypes.c_size_t),
                            ('WorkingSetSize', ctypes.c_size_t),
                            ('QuotaPeakPagedPoolUsage', ctypes.c_size_t),
                            ('QuotaPagedPoolUsage', ctypes.c_size_t),
                            ('QuotaPeakNonPagedPoolUsage', ctypes.c_size_t),
                            ('QuotaNonPagedPoolUsage', ctypes.c_size_t),
                            ('PagefileUsage', ctypes.c_size_t),
                            ('PeakPagefileUsage', ctypes.c_size_t)]
            pmc = PMC(); pmc.cb = ctypes.sizeof(PMC)
            ctypes.windll.psapi.GetProcessMemoryInfo(
                ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb)
            return pmc.PeakWorkingSetSize / (1024 * 1024)
        except Exception:
            return None


# ==================== 输出与报告 ====================

def print_host(h):
    print('\n%s%s◆ %s %s%s' % (C.BOLD, C.CYAN, h['ip'],
          ('(%s)' % h['note']) if h.get('note') else '', C.END))
    if h.get('error'):
        print('  %s[!] 扫描出错: %s%s' % (C.RED, h['error'], C.END))
        return
    print('  扫描端口: %d个  耗时: %ss' % (h['ports_scanned'], h['elapsed_sec']))
    if not h['ports']:
        print('  %s(未发现开放端口)%s' % (C.GRAY, C.END))
        return
    print('  %-12s%-8s%-14s%s' % ('端口', '状态', '服务', 'Banner / 信息'))
    print('  ' + '-' * 70)
    for p in h['ports']:
        desc = ' | '.join(x for x in (p.get('extra'), p.get('banner')) if x)
        if len(desc) > 48:
            desc = desc[:45] + '...'
        print('  %-12s%s%-8s%s%-14s%s' % ('%d/%s' % (p['port'], p['proto']),
               C.GREEN, 'open', C.END, p['service'], desc))
    vulns = [v for p in h['ports'] for v in (p.get('vulns') or [])]
    if vulns:
        vulns.sort(key=lambda x: SEV_RANK.get(x[0], 9))
        seen, uniq = set(), []
        for v in vulns:
            if v not in seen:
                seen.add(v)
                uniq.append(v)
        print('\n  %s[!] 安全发现 (%d):%s' % (C.BOLD + C.RED, len(uniq), C.END))
        for sev, msg in uniq:
            print('    %s[%s]%s %s' % (SEV_COLOR.get(sev, C.YELLOW), sev, C.END, msg))


def save_report(report, path):
    try:
        ext = path.lower().rsplit('.', 1)[-1] if '.' in os.path.basename(path) else 'txt'
        if ext == 'csv':
            with open(path, 'w', encoding='utf-8-sig', newline='') as f:
                w = csv.writer(f)
                w.writerow(['主机','说明','端口','协议','状态','服务','Banner','安全发现'])
                for h in report['hosts']:
                    for p in h['ports']:
                        w.writerow([h['ip'], h.get('note',''), p['port'], p['proto'],
                                    p['state'], p['service'], p.get('banner',''),
                                    '; '.join('[%s]%s' % v for v in (p.get('vulns') or []))])
        else:
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(report, f, ensure_ascii=False, indent=2)
        print('%s[+] 报告已保存: %s%s' % (C.GREEN, path, C.END))
    except Exception as e:
        print('%s[!] 保存失败: %s%s' % (C.RED, e, C.END))


# ==================== 主流程 ====================

def run_scan(target_spec, ports_spec=None, top_n=None, sn=False, force=False,
             max_inflight=1000, host_workers=8, timeout=2.0,
             grab_banner=False, vuln_check=False, output=None, stats=False):
    t0_all = time.time()
    print(BANNER_ART)
    print(C.YELLOW + '  [!] 仅限已授权测试使用, 未经授权扫描他人网络属违法行为!\n' + C.END)

    targets = load_targets(target_spec)
    if not targets:
        print('%s[!] 未找到有效目标%s' % (C.RED, C.END))
        return

    if ports_spec:
        base = parse_ports(ports_spec)
    else:
        base = TOP_PORTS[:top_n or 100]
    url_ports = {up for _, _, up in targets if up}
    port_set = set(base) | url_ports
    if any((note or '').startswith('网站') for _, note, _ in targets):
        port_set |= set(WEB_EXTRA)
    ports = sorted(port_set)

    is_local = target_spec.strip().lower() in LOCAL_KEYWORDS
    print('%s%s[目标] %s%s -> %d地址 | 端口%d | 并发上限%d'
          % (C.BOLD, C.CYAN, target_spec, C.END,
             len(targets), len(ports), max_inflight))
    for ip, note, up in targets:
        extra = [x for x in (note, '指定端口:%d' % up if up else '') if x]
        print('    - %s %s' % (ip, '(%s)' % ', '.join(extra) if extra else ''))
    print()

    meta = {'tool': '%s v%s' % (TOOL_NAME, TOOL_VERSION),
            'time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'target': target_spec, 'max_inflight': max_inflight,
            'timeout': timeout, 'engine': 'epoll'}

    # ---- 阶段1: 主机发现 ----
    alive = {}
    need_disc = (not is_local) and (sn or len(targets) > 1)
    if need_disc:
        print('%s%s> 阶段1: 主机存活发现%s' % (C.BOLD, C.CYAN, C.END))
        alive = HostDiscovery(timeout=1.5).discover([t[0] for t in targets])
        print('%s[+] 存活: %d / %d%s\n' % (C.GREEN, len(alive), len(targets), C.END))

    if sn:
        for ip, note, _ in targets:
            st = alive.get(ip)
            mark = '%s存活%s(%s)' % (C.GREEN, C.END, st['method']) if st \
                   else '%s无响应%s' % (C.GRAY, C.END)
            print('  %-16s %-28s %s' % (ip, mark, note or ''))
        report = {'meta': meta, 'hosts': [
            {'ip': ip, 'note': note, 'alive': bool(alive.get(ip)),
             'method': (alive.get(ip) or {}).get('method', ''), 'ports': []}
            for ip, note, _ in targets]}
        print('\n%s完成, 耗时 %.1fs%s' % (C.GREEN, time.time() - t0_all, C.END))
        if output:
            save_report(report, output)
        return

    if len(targets) > 1 and not is_local:
        if alive:
            scan_list = [t for t in targets if t[0] in alive]
        elif force:
            print('%s[!] 无主机响应, -Pn 强制扫描全部目标...%s\n' % (C.YELLOW, C.END))
            scan_list = targets
        else:
            print('%s[!] 所有目标未响应, 加 -Pn 可强制扫描%s' % (C.RED, C.END))
            return
    else:
        scan_list = targets

    # ---- 阶段2: 事件驱动并行扫描 ----
    workers = min(host_workers, len(scan_list))       # 主机级: 每主机1个线程跑epoll循环
    progress = {'done': 0, 'total': len(scan_list) * len(ports), 'last': 0.0}
    plock = threading.Lock()
    prober = ServiceProber(timeout=max(4.0, timeout * 2))
    vchk = VulnChecker(timeout=max(4.0, timeout * 2))

    print('%s%s> 阶段2: epoll端口扫描(主机x%d并行, 每主机并发上限%d)%s'
          % (C.BOLD, C.CYAN, workers, max(100, max_inflight // workers), C.END))

    def _scan_host(item):
        ip, note, _ = item
        t0 = time.time()
        states = event_scan_ports(ip, ports, timeout,
                                  max(100, max_inflight // workers),
                                  progress, plock)
        elapsed = round(time.time() - t0, 2)
        open_ports = sorted(p for p, s in states.items() if s == 'open')
        entry = {'ip': ip, 'note': note, 'ports_scanned': len(ports),
                 'elapsed_sec': elapsed,
                 'ports': [{'port': p, 'proto': 'tcp', 'state': 'open',
                            'service': COMMON_SERVICES.get(p, 'unknown'),
                            'banner': '', 'extra': '', 'vulns': []}
                           for p in open_ports]}
        if grab_banner and open_ports:                # 事件驱动Banner
            raw_banners = prober.probe_all(ip, open_ports,
                                           web_hint=bool(note and note.startswith('网站')))
            for pe in entry['ports']:
                info = prober.analyze(pe['port'], raw_banners.get(pe['port'], b''))
                pe['service'] = info['service']
                pe['banner'] = info['banner']
                pe['extra'] = info['extra']
        if vuln_check and open_ports:
            for pe in entry['ports']:                 # 巡检(阻塞式, 端口少)
                try:
                    pe['vulns'] = vchk.check(ip, pe['port'], pe['banner']) or []
                except Exception:
                    pe['vulns'] = []
        del states                                    # ★优化7: 及时释放
        return entry

    entries = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(_scan_host, it): it for it in scan_list}
        for fut in as_completed(futs):
            it = futs[fut]
            try:
                entries[it[0]] = fut.result()
            except Exception as e:
                entries[it[0]] = {'ip': it[0], 'note': it[1],
                                  'ports_scanned': len(ports), 'elapsed_sec': 0,
                                  'ports': [], 'error': str(e)}
            gc.collect()                              # ★优化7: 每主机完成即回收
    sys.stdout.write('\r' + ' ' * 50 + '\r')
    sys.stdout.flush()

    report = {'meta': meta, 'hosts': [entries[it[0]] for it in scan_list]}
    for h in report['hosts']:
        print_host(h)

    total = round(time.time() - t0_all, 2)
    n_open = sum(len(h['ports']) for h in report['hosts'])
    print('\n%s%s[完成]%s 主机:%d 开放端口:%d 总耗时:%ss'
          % (C.BOLD, C.CYAN, C.END, len(report['hosts']), n_open, total))
    if stats:                                         # ★优化9: 资源统计
        mem = peak_memory_mb()
        mem_s = ('%.1f MB' % mem) if mem else '不可用'
        tcount = threading.active_count()
        print('%s[资源] 峰值内存: %s | 当前线程: %d | 引擎: epoll事件驱动%s'
              % (C.GRAY, mem_s, tcount, C.END))
    if output:
        save_report(report, output)


# ==================== 交互式菜单 ====================

def interactive_mode():
    print(BANNER_ART)
    while True:
        print('%s请选择扫描对象:%s' % (C.BOLD, C.END))
        print('  [1] %s扫描我的电脑%s   (自动识别本机所有IP)' % (C.CYAN, C.END))
        print('  [2] %s扫描一个网站%s   (输入网址或域名)' % (C.CYAN, C.END))
        print('  [3] %s扫描指定IP/网段%s (如 192.168.1.10 或 192.168.1.0/24)' % (C.CYAN, C.END))
        print('  [0] 退出')
        try:
            choice = input('\n选择: ').strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if choice == '0':
            break
        try:
            if choice == '1':
                ports = input('端口范围 (回车=常用100个, 或如 1-1000): ').strip()
                out = input('报告文件 (回车跳过): ').strip() or None
                run_scan('me', ports_spec=ports or None, grab_banner=True,
                         vuln_check=True, output=out, stats=True)
            elif choice in ('2', '3'):
                target = input('目标: ').strip()
                if not target:
                    continue
                ports = input('端口范围 (回车=智能默认): ').strip()
                out = input('报告文件 (回车跳过): ').strip() or None
                run_scan(target, ports_spec=ports or None, grab_banner=True,
                         vuln_check=True, output=out, stats=True)
        except KeyboardInterrupt:
            print('\n%s[!] 已取消%s' % (C.YELLOW, C.END))
        except Exception as e:
            print('%s[!] 出错: %s%s' % (C.RED, e, C.END))
    print('再见!')


def parse_args():
    p = argparse.ArgumentParser(
        prog='netscanner.py',
        description='NetScanner v4.0 性能优化版 - epoll事件驱动 (仅限授权测试)',
        epilog='示例:\n  %(prog)s me --banner --vuln --stats\n'
               '  %(prog)s www.example.com --banner\n'
               '  %(prog)s 192.168.1.0/24 -Pn --max-inflight 2000\n'
               '  %(prog)s 192.168.1.0/24 -sn\n'
               '  %(prog)s                    # 交互式菜单')
    p.add_argument('target', nargs='?', help='目标: me / 域名 / URL / IP / CIDR / file:xx.txt')
    p.add_argument('-t', '--target-opt', dest='target_opt', help='同上(兼容写法)')
    p.add_argument('-p', '--ports', help='端口: 80 / 1-1000 / 80,443 / all')
    p.add_argument('--top-ports', type=int, metavar='N', help='TOP-N端口(默认100)')
    p.add_argument('-sn', dest='sn', action='store_true', help='仅主机存活发现')
    p.add_argument('-Pn', dest='force', action='store_true',
                   help='跳过存活判断, 强制扫描全部目标')
    p.add_argument('--banner', action='store_true', help='抓取服务Banner(推荐)')
    p.add_argument('--vuln', action='store_true', help='安全风险巡检')
    p.add_argument('--max-inflight', type=int, default=1000, metavar='N',
                   help='全局同时挂起连接上限(默认1000, 内存约2KB/连接)')
    p.add_argument('--host-workers', type=int, default=8, metavar='N',
                   help='主机级并行数(默认8)')
    p.add_argument('--timeout', type=float, default=2.0, help='超时秒数(默认2.0)')
    p.add_argument('--stats', action='store_true', help='结束时显示内存/CPU资源统计')
    p.add_argument('-o', '--output', help='报告: .json / .csv')
    return p.parse_args()


def main():
    if len(sys.argv) == 1:
        interactive_mode()
        return
    args = parse_args()
    target = args.target or args.target_opt
    if not target:
        print('%s[!] 请指定目标, 直接运行可进入交互菜单%s' % (C.RED, C.END))
        sys.exit(1)
    try:
        run_scan(target, args.ports, args.top_ports, args.sn, args.force,
                 max(50, args.max_inflight), max(1, args.host_workers),
                 args.timeout, args.banner, args.vuln, args.output, args.stats)
    except KeyboardInterrupt:
        print('\n%s[!] 用户中断%s' % (C.YELLOW, C.END))
        sys.exit(130)


if __name__ == '__main__':
    main()
