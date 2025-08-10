# Monitoring/modules/request_ai.py

import json, logging, logging.handlers, threading, time, requests, os, queue, re, math, random
from collections import defaultdict, deque
from scapy.all import IP, TCP, UDP, ICMP, IPv6, Raw
from datetime import datetime

# ================== Logger ==================
ai_logger = logging.getLogger('packet_monitor')
if not ai_logger.handlers:
    os.makedirs("ai_requests", exist_ok=True)
    log_path = os.path.join("ai_requests", "ai.log")
    fh = logging.handlers.RotatingFileHandler(log_path, maxBytes=5_000_000, backupCount=3, encoding='utf-8')
    sh = logging.StreamHandler()
    fmt = logging.Formatter('%(asctime)s [%(levelname)s] %(name)s: %(message)s')
    fh.setFormatter(fmt); sh.setFormatter(fmt)
    ai_logger.addHandler(fh); ai_logger.addHandler(sh)
    ai_logger.setLevel(logging.INFO)

# ================== UNSW-NB15 schema ==================
NUSW_NB15_FEATURES = [
    'srcip','sport','dstip','dsport','proto','state','dur','sbytes','dbytes','sttl','dttl',
    'sloss','dloss','service','Sload','Dload','Spkts','Dpkts','swin','dwin','stcpb','dtcpb',
    'smeansz','dmeansz','trans_depth','res_bdy_len','Sjit','Djit','Stime','Ltime','Sintpkt',
    'Dintpkt','tcprtt','synack','ackdat','is_sm_ips_ports','ct_state_ttl','ct_flw_http_mthd',
    'is_ftp_login','ct_ftp_cmd','ct_srv_src','ct_srv_dst','ct_dst_ltm','ct_src_ltm',
    'ct_src_dport_ltm','ct_dst_sport_ltm','ct_dst_src_ltm','attack_cat','Label'
]

SAVE_DIR = "ai_requests"
os.makedirs(SAVE_DIR, exist_ok=True)

HTTP_METHOD_PREFIXES = (b'GET', b'POST', b'HEAD', b'PUT', b'DELETE', b'PATCH', b'OPTIONS')
FTP_CMD_PREFIXES   = (b'USER ', b'PASS ', b'RETR ', b'STOR ', b'LIST', b'PASV', b'PORT', b'QUIT')
CONTENT_LENGTH_RE  = re.compile(br'Content-Length:\s*(\d+)', re.IGNORECASE)

# ================== Tunables ==================
FLOW_KEY_MODE = 'biflow'   # 'biflow' | 'uniflow'  (biflow=정렬 5튜플로 양방향 통합, uniflow=방향 그대로 분리)

# 전송 제어
MAX_RPS = 5
SEND_JITTER = 0.25
LINGER_AFTER_CLOSE = 2.0         # ▲ 1.5 -> 2.0 (자연스러운 이어붙이기)

# 기본 idle/active
TCP_ACTIVE = 420.0               # ▲ 300 -> 420
TCP_IDLE_EST = 25.0              # ▲ 18 -> 25
TCP_IDLE_HANDSHAKE = 5.0         # ▲ 4 -> 5
UDP_IDLE, UDP_ACTIVE   = 4.0, 40.0
ICMP_IDLE, ICMP_ACTIVE = 2.5, 10.0

# 서비스 기반 idle
HTTP_IDLE_NORM  = (4.5, 7.5)     # ▲ 2.5–4.0 -> 4.5–7.5 (일반 HTTP 더 길게)
HTTP_IDLE_BURST = (4.0, 8.0)     # ▲ 2.5–5.0 -> 4.0–8.0
DNS_IDLE        = (0.25, 0.45)
ICMP_IDLE_R     = (0.25, 0.45)

# Slowloris 후보
SLOWLORIS_MIN_FWD_PKTS = 8
SLOWLORIS_MAX_REV_PKTS = 1
SLOWLORIS_MIN_MS_GAP   = 500.0
SLOWLORIS_IDLE         = (25.0, 50.0)

# SYN-only
SYN_ONLY_IDLE = (0.7, 1.1)

# 품질 게이트
MIN_FLOW_DUR = 1.0
MIN_PACKETS  = 4
MIN_BYTES    = 800

# Load 계산 보호 (과대 방지)
MIN_LOAD_DUR_FLOOR = 0.50         # ▲ 0.20 -> 0.50 (Sload/Dload 급등 억제)
LOAD_CAP_BPS       = 8_000_000    # ▼ 20Mbps -> 8Mbps

# 지터 계산
JITTER_CLAMP_MS = 1500.0
MIN_JITTER_SAMPLES = 3

# 포트→서비스 힌트
PORT_SERVICE = {80:'http', 3000:'http', 443:'https', 22:'ssh', 53:'dns', 123:'ntp', 873:'rsync', 21:'ftp'}

def _now_ts(): return time.time()

def _flow_key(sip, sport, dip, dsport, proto):
    sport = int(sport) if sport is not None else 0
    dsport = int(dsport) if dsport is not None else 0
    if FLOW_KEY_MODE == 'uniflow':
        return (sip, sport, dip, dsport, proto), True
    left, right = (sip, sport, proto), (dip, dsport, proto)
    return ((sip, sport, dip, dsport, proto), True) if left <= right else ((dip, dsport, sip, sport, proto), False)

# ---- 최소 ct_*만 유지 ----
class SlidingWindowTiny:
    def __init__(self, size=100):
        self.size=size; self.deq=deque()
        self.c_dst=defaultdict(int); self.c_src=defaultdict(int)
    def add(self, s):
        self.deq.append(s); self.c_dst[s['dstip']]+=1; self.c_src[s['srcip']]+=1
        while len(self.deq)>self.size:
            o=self.deq.popleft(); self.c_dst[o['dstip']]-=1; self.c_src[o['srcip']]-=1
    def counts(self, s):
        return {'ct_srv_src':0,'ct_srv_dst':0,'ct_dst_ltm':self.c_dst[s['dstip']],
                'ct_src_ltm':self.c_src[s['srcip']],'ct_src_dport_ltm':0,'ct_dst_sport_ltm':0,
                'ct_dst_src_ltm':0,'ct_state_ttl':0,'ct_flw_http_mthd':0,'ct_ftp_cmd':0}

class OnlineStats:
    def __init__(self): self.n=0; self.mean=0.0; self.M2=0.0
    def add(self,x): self.n+=1; d=x-self.mean; self.mean+=d/self.n; self.M2+=d*(x-self.mean)
    @property
    def avg(self): return self.mean if self.n>0 else 0.0
    @property
    def std(self):
        if self.n<MIN_JITTER_SAMPLES: return 0.0
        return math.sqrt(self.M2/(self.n-1))

# ================== Main ==================
class AIRequestSender:
    """5-튜플 묶기 + orig(첫 SYN/첫 패킷) 고정 + TCP FSM + 행동 기반 가변 idle(보수적 클램프 포함)"""
    def __init__(self, ai_endpoint_url, result_queue, send_queue_size=2000):
        self.ai_endpoint_url = ai_endpoint_url
        self.result_queue = result_queue
        self.lock = threading.Lock()
        self.flows = {}
        self._pending_close = {}
        self.timer=None; self.is_running=False

        self.sw = SlidingWindowTiny(100)

        self.send_queue = queue.Queue(maxsize=send_queue_size)
        self.sender_thread=None

    # ---------- 내부 ----------
    def _new_flow(self, key, a_ip, a_pt, b_ip, b_pt, proto, ts):
        f = {k:0 for k in NUSW_NB15_FEATURES}
        f.update({
            'srcip':a_ip,'sport':int(a_pt) if a_pt else 0,'dstip':b_ip,'dsport':int(b_pt) if b_pt else 0,
            'proto':proto,'Stime':ts,'Ltime':ts,
            'is_sm_ips_ports': 1 if (a_ip==b_ip and (int(a_pt) if a_pt else 0)==(int(b_pt) if b_pt else 0)) else 0,
            'Spkts':0,'Dpkts':0,'sbytes':0,'dbytes':0,'smeansz':0.0,'dmeansz':0.0,
            'state':'','service':'','sttl':0,'dttl':0,'swin':0,'dwin':0,'stcpb':0,'dtcpb':0,
            'trans_depth':0,'res_bdy_len':0,'has_http_mthd':0,'has_ftp_cmd':0,'is_ftp_login':0,
            'Sintpkt':0.0,'Dintpkt':0.0,'Sjit':0.0,'Djit':0.0,
            '_last_ts_s':None,'_last_ts_d':None,'_stats_s':OnlineStats(),'_stats_d':OnlineStats(),
            'first_syn_ts':None,'first_synack_ts':None,'first_ack_ts':None,
            '_tcp_state':'NEW','_fin_fwd':False,'_fin_rev':False,'_fin_fwd_acked':False,'_fin_rev_acked':False,
            'start_ts':ts,'last_ts':ts,'closed':False,'close_reason':'',
            'orig':None, '_a':(a_ip,int(a_pt) if a_pt else 0), '_b':(b_ip,int(b_pt) if b_pt else 0),
        })
        self.flows[key]=f
        ai_logger.info(f"[FLOW-OPEN] {key}")

    def _mark_closed(self, key, reason):
        f=self.flows.get(key)
        if f and not f['closed']:
            f['closed']=True; f['close_reason']=reason
            self._pending_close[key]={'flow':f,'deadline':_now_ts()+LINGER_AFTER_CLOSE}
            self.flows.pop(key,None)
            ai_logger.info(f"[FLOW-CLOSE] {key} reason={reason}")

    def _set_origin_if_needed(self, f, sip, sport, dip, dsport, is_tcp, flags, ts):
        if f['orig'] is not None: return
        if is_tcp and (flags & 0x02) and not (flags & 0x10):
            f['orig']=(sip,sport,dip,dsport)
        else:
            f['orig']=(sip,sport,dip,dsport)
        f['srcip'],f['sport'],f['dstip'],f['dsport']=sip,sport,dip,dsport
        f['Stime']=ts

    def _is_forward(self, f, sip, sport, dip, dsport):
        return True if f['orig'] is None else f['orig']==(sip,sport,dip,dsport)

    def _update_means(self, f):
        if f['Spkts']>0: f['smeansz']=f['sbytes']/float(f['Spkts'])
        if f['Dpkts']>0: f['dmeansz']=f['dbytes']/float(f['Dpkts'])
        if f['_stats_s'].n>=MIN_JITTER_SAMPLES:
            f['Sintpkt']=f['_stats_s'].avg; f['Sjit']=f['_stats_s'].std
        else: f['Sintpkt']=0.0; f['Sjit']=0.0
        if f['_stats_d'].n>=MIN_JITTER_SAMPLES:
            f['Dintpkt']=f['_stats_d'].avg; f['Djit']=f['_stats_d'].std
        else: f['Dintpkt']=0.0; f['Djit']=0.0

    # ---- 행동 기반 프로파일 → idle 선택 ----
    def _behavior_profile(self, f):
        proto=f.get('proto'); svc=f.get('service') or PORT_SERVICE.get(f.get('dsport'), '')

        # 1) SYN-only (스캔/DoS)
        if proto=='tcp' and f.get('first_syn_ts') and f.get('first_synack_ts') is None and f.get('Dpkts',0)==0:
            return 'syn_only'

        # 2) Slowloris 후보
        if proto=='tcp' and (svc=='http'):
            if f['Spkts']>=SLOWLORIS_MIN_FWD_PKTS and f['Dpkts']<=SLOWLORIS_MAX_REV_PKTS and f['Sintpkt']>=SLOWLORIS_MIN_MS_GAP:
                return 'slowloris'

        # 3) HTTP 버스트(스캐너/펜테스트) — 더 보수적으로 (과대 판별 완화)
        #    짧은 간격의 다중 요청이 일정 수준 이상일 때만
        if svc=='http':
            if f['trans_depth'] >= 10 and f['Sintpkt'] > 0 and f['Sintpkt'] <= 150.0 and f['smeansz'] <= 600:
                return 'http_burst'
    
        # 4) 서비스별 단명 트래픽
        if svc=='dns': return 'dns_short'
        if proto=='icmp': return 'icmp_short'

        # 5) 일반
        if svc=='http': return 'http_normal'
        return 'generic'

    def _idle_window_for_profile(self, profile):
        if profile=='syn_only':   return SYN_ONLY_IDLE
        if profile=='slowloris':  return SLOWLORIS_IDLE
        if profile=='http_burst': return HTTP_IDLE_BURST
        if profile=='dns_short':  return DNS_IDLE
        if profile=='icmp_short': return ICMP_IDLE_R
        if profile=='http_normal':return HTTP_IDLE_NORM
        # generic: 일반 TCP는 더 길게
        return (TCP_IDLE_EST*0.9, TCP_IDLE_EST*1.2)

    def _looks_benign(self, f):
        """HTTP(S) 정상 응답형 트래픽을 완화: 응답이 요청보다 크고 양방향 패킷이 충분하며
        inter-arrival이 너무 촘촘하지 않으면 정상으로 간주."""
        svc = f.get('service')
        if svc not in ('http', 'https'):
            return False
        # EST 또는 거의 EST(3-way가 진행된) 상태일 것
        if f.get('_tcp_state') not in ('EST', 'SYN_RECV'):
            return False
        # 양방향 패킷 충분 + 응답이 요청보다 큼 + 응답 바디 존재
        if f.get('Spkts',0) >= 2 and f.get('Dpkts',0) >= 2 and f.get('dbytes',0) >= 1.5 * f.get('sbytes',0) and f.get('res_bdy_len',0) > 0:
            # 인간/일반 서비스스러운 템포 (30ms ~ 1000ms)
            sint = f.get('Sintpkt', 0.0) or 0.0
            if 30.0 <= sint <= 1000.0 and f.get('trans_depth',0) <= 4:
                return True
        return False

    def _apply_benign_dampening(self, f):
        """정상 패턴이 확실한 경우, 과대 가중치를 유발하는 피처를 완화/중립화."""
        # 더 보수적 클램프
        f['trans_depth'] = min(f.get('trans_depth',0), 4)
        f['res_bdy_len'] = min(f.get('res_bdy_len',0), 1_500_000)  # 1.5MB
        # Load 완화: 분모 바닥을 더 높이고 cap도 낮춤
        denom = max(f.get('dur',0.0), 0.8)
        f['Sload'] = min((f.get('sbytes',0)*8.0)/denom if f.get('sbytes',0) else 0.0, 5_000_000)
        f['Dload'] = min((f.get('dbytes',0)*8.0)/denom if f.get('dbytes',0) else 0.0, 5_000_000)
        # 모델에 노이즈가 되는 TCP 헤더 값은 0으로(분포 안정화)
        f['swin'] = 0; f['dwin'] = 0; f['stcpb'] = 0; f['dtcpb'] = 0
        # 정상에서는 ct_* 영향 제거
        f['ct_srv_src']=0; f['ct_srv_dst']=0; f['ct_dst_ltm']=0; f['ct_src_ltm']=0
        f['ct_src_dport_ltm']=0; f['ct_dst_sport_ltm']=0; f['ct_dst_src_ltm']=0
        
    # ================== Packet ==================
    def process_packet(self, packet):
        if not (IP in packet or IPv6 in packet): return
        try:
            if IP in packet:
                sip,dip=packet[IP].src,packet[IP].dst; sttl=int(packet[IP].ttl); size=int(len(packet[IP]))
            else:
                sip,dip=packet[IPv6].src,packet[IPv6].dst; sttl=0; size=int(len(packet[IPv6]))

            sport=dsport=None; proto=''; service=''; flags=0; tcp_seq=0; tcp_win=0
            if TCP in packet:
                sport,dsport=int(packet[TCP].sport),int(packet[TCP].dport)
                proto='tcp'; flags=int(packet[TCP].flags); tcp_seq=int(packet[TCP].seq); tcp_win=int(packet[TCP].window)
                if Raw in packet:
                    p=packet[Raw].load
                    if p.startswith(HTTP_METHOD_PREFIXES) or p.startswith(b'HTTP/'): service='http'
                    if (sport==21 or dsport==21) and p.startswith(FTP_CMD_PREFIXES): service = service or 'ftp'
            elif UDP in packet:
                sport,dsport=int(packet[UDP].sport),int(packet[UDP].dport); proto='udp'
            elif ICMP in packet:
                sport=dsport=0; proto='icmp'
            else:
                return
            if not service and dsport is not None: service = PORT_SERVICE.get(dsport, '')

            ts=float(packet.time)
            key,_=_flow_key(sip, sport, dip, dsport, proto)

            with self.lock:
                # revive (유예 중 재등장)
                if key in self._pending_close:
                    it=self._pending_close.pop(key)
                    f=it['flow']; f['closed']=False; f['close_reason']=''; self.flows[key]=f

                if key not in self.flows:
                    a_ip,a_pt,b_ip,b_pt,_=key
                    self._new_flow(key,a_ip,a_pt,b_ip,b_pt,proto,ts)
                f=self.flows[key]

                self._set_origin_if_needed(f, sip, int(sport) if sport else 0, dip, int(dsport) if dsport else 0,
                                           is_tcp=(proto=='tcp'), flags=flags, ts=ts)
                is_fwd = self._is_forward(f, sip, int(sport) if sport else 0, dip, int(dsport) if dsport else 0)

                # 집계 + TTL + inter-arrival
                if is_fwd:
                    f['Spkts']+=1; f['sbytes']+=size
                    if f.get('sttl',0)==0 and sttl: f['sttl']=sttl
                    if f['_last_ts_s'] is not None:
                        dms=(ts-f['_last_ts_s'])*1000.0
                        if dms>=0: f['_stats_s'].add(min(dms, JITTER_CLAMP_MS))
                    f['_last_ts_s']=ts
                    if proto=='tcp':
                        if f['swin']==0 and (flags & 0x02): f['swin']=tcp_win
                        if f['stcpb']==0 and (flags & 0x02): f['stcpb']=tcp_seq
                else:
                    f['Dpkts']+=1; f['dbytes']+=size
                    if f.get('dttl',0)==0 and sttl: f['dttl']=sttl
                    if f['_last_ts_d'] is not None:
                        dms=(ts-f['_last_ts_d'])*1000.0
                        if dms>=0: f['_stats_d'].add(min(dms, JITTER_CLAMP_MS))
                    f['_last_ts_d']=ts
                    if proto=='tcp':
                        if f['dwin']==0 and ((flags & 0x12)==0x12): f['dwin']=tcp_win
                        if f['dtcpb']==0 and ((flags & 0x12)==0x12): f['dtcpb']=tcp_seq

                # L7 힌트
                if proto=='tcp' and Raw in packet:
                    p=packet[Raw].load
                    if p.startswith(HTTP_METHOD_PREFIXES):
                        f['trans_depth']+=1; f['has_http_mthd']=1
                    if p.startswith(b'HTTP/'):
                        m=CONTENT_LENGTH_RE.search(p)
                        if m:
                            try: f['res_bdy_len']+=int(m.group(1))
                            except: pass
                    if (f['sport']==21 or f['dsport']==21) and p.startswith(FTP_CMD_PREFIXES):
                        f['has_ftp_cmd']=1
                        if p.startswith(b'USER ') or p.startswith(b'PASS '): f['is_ftp_login']=1

                if not f.get('service'): f['service']=service or ''
                f['Ltime']=ts; f['last_ts']=ts
                self._update_means(f)

                # TCP FSM
                if proto=='tcp':
                    is_syn=(flags & 0x02)!=0; is_ack=(flags & 0x10)!=0
                    is_fin=(flags & 0x01)!=0; is_rst=(flags & 0x04)!=0

                    if is_fwd and is_syn and not is_ack and f['first_syn_ts'] is None: f['first_syn_ts']=ts
                    if (not is_fwd) and is_syn and is_ack and f['first_synack_ts'] is None: f['first_synack_ts']=ts
                    if is_fwd and is_ack and f['first_synack_ts'] is not None and f['first_ack_ts'] is None: f['first_ack_ts']=ts

                    s=f['_tcp_state']
                    if s=='NEW' and is_fwd and is_syn and not is_ack: f['_tcp_state']='SYN_SENT'
                    elif s in ('NEW','SYN_SENT') and (not is_fwd) and is_syn and is_ack: f['_tcp_state']='SYN_RECV'
                    elif is_ack and f['first_synack_ts'] is not None and f['first_ack_ts'] is not None:
                        f['_tcp_state']='EST'

                    if is_fin:
                        if is_fwd: f['_fin_fwd']=True
                        else:      f['_fin_rev']=True
                    if is_ack:
                        if f['_fin_fwd'] and (not is_fwd): f['_fin_fwd_acked']=True
                        if f['_fin_rev'] and is_fwd:       f['_fin_rev_acked']=True
                    if is_rst:
                        f['state']='RST'; self._mark_closed(key,'tcp-rst')
                    elif f['_fin_fwd'] and f['_fin_rev'] and f['_fin_fwd_acked'] and f['_fin_rev_acked']:
                        f['state']='FIN'; self._mark_closed(key,'tcp-fin')

        except Exception as e:
            ai_logger.error(f"패킷 처리 중 오류: {e}")

    # ================== Sweeper ==================
    def _flush_ready_flows(self):
        now=_now_ts(); finalize=[]
        with self.lock:
            for key,f in list(self.flows.items()):
                if f.get('closed'): continue
                idle = now - f['last_ts']; active = now - f['start_ts']
                proto=f.get('proto')

                # 프로파일별 idle
                prof = self._behavior_profile(f)
                idle_min, idle_max = self._idle_window_for_profile(prof)
                fast_idle = random.uniform(idle_min, idle_max)
                if idle >= fast_idle:
                    self._mark_closed(key, f'{prof}-idle'); continue

                # 보조 idle/active
                if proto=='tcp':
                    s=f.get('_tcp_state','NEW')
                    hard_idle = TCP_IDLE_EST if s in ('EST','SYN_RECV') else TCP_IDLE_HANDSHAKE
                    if idle >= hard_idle: self._mark_closed(key,'idle-timeout'); continue
                    if active >= TCP_ACTIVE: self._mark_closed(key,'active-timeout'); continue
                elif proto=='udp':
                    if idle >= UDP_IDLE: self._mark_closed(key,'idle-timeout'); continue
                    if active >= UDP_ACTIVE: self._mark_closed(key,'active-timeout'); continue
                else:
                    if idle >= ICMP_IDLE: self._mark_closed(key,'idle-timeout'); continue
                    if active >= ICMP_ACTIVE: self._mark_closed(key,'active-timeout'); continue

        with self.lock:
            for key,item in list(self._pending_close.items()):
                if now >= item['deadline']: finalize.append(key)
        for key in finalize:
            with self.lock:
                item=self._pending_close.pop(key,None)
            if item: self._finalize_and_queue(item['flow'], key)

    # ================== Finalize & Send ==================
    def _finalize_and_queue(self, f, key):
        if f is None: return
        try:
            # duration(초)
            f['dur'] = round(float(f.get('Ltime',0))-float(f.get('Stime',0)), 6) if f.get('Ltime') and f.get('Stime') else 0.0
            denom = max(f['dur'], MIN_LOAD_DUR_FLOOR)
            f['Sload'] = min((f['sbytes']*8.0)/denom if f['sbytes'] else 0.0, LOAD_CAP_BPS)
            f['Dload'] = min((f['dbytes']*8.0)/denom if f['dbytes'] else 0.0, LOAD_CAP_BPS)
            if f['Spkts']>0: f['smeansz']=f['sbytes']/float(f['Spkts'])
            if f['Dpkts']>0: f['dmeansz']=f['dbytes']/float(f['Dpkts'])

            # TCP RTO 계열
            if f.get('first_syn_ts') and f.get('first_synack_ts'):
                f['synack']=max(0.0, f['first_synack_ts']-f['first_syn_ts'])
            else: f['synack']=0.0
            if f.get('first_synack_ts') and f.get('first_ack_ts'):
                f['ackdat']=max(0.0, f['first_ack_ts']-f['first_synack_ts'])
            else: f['ackdat']=0.0
            f['tcprtt']=(f['synack'] or 0.0)+(f['ackdat'] or 0.0)

            # state 보정
            if not f.get('state'):
                if f.get('proto')=='tcp':
                    if f.get('close_reason','').startswith('tcp-'): f['state']=f['close_reason'].split('-')[1].upper()
                    elif f.get('Spkts',0)>0 and f.get('Dpkts',0)>0: f['state']='CON'
                    else: f['state']='INT'
                elif f.get('proto')=='udp':
                    f['state']='CON' if (f.get('Spkts',0)>0 and f.get('Dpkts',0)>0) else 'INT'
                else:
                    f['state']='ECR' if (f.get('Spkts',0)>0 and f.get('Dpkts',0)>0) else 'ECO'

            # ---- 과대 가중치 방지: 보수적 클램프 ----
            # HTTP 요청 수는 8로 클램프, 응답 바디 합은 2MB로 클램프
            if f.get('trans_depth',0) > 8: f['trans_depth'] = 8
            if f.get('res_bdy_len',0) > 2*1024*1024: f['res_bdy_len'] = 2*1024*1024

            # --- Benign dampening 처리 ---
            if self._looks_benign(f):
                self._apply_benign_dampening(f)
                # benign이면 ct_*는 적용 안 함
            else:
                counts = self.sw.counts({'srcip':f['srcip'],'dstip':f['dstip']})
                f.update(counts)
                self.sw.add({'srcip':f['srcip'],'dstip':f['dstip']})
                
                        # 최소 ct_* 업데이트
            counts=self.sw.counts({'srcip':f['srcip'],'dstip':f['dstip']})
            f.update(counts); self.sw.add({'srcip':f['srcip'],'dstip':f['dstip']})

            # 품질 게이트
            total_pkts=f.get('Spkts',0)+f.get('Dpkts',0)
            total_bytes=f.get('sbytes',0)+f.get('dbytes',0)
            exceptional = f.get('close_reason','').endswith('-idle') or f.get('close_reason','').startswith('tcp-') or f.get('close_reason') in ('idle-timeout','active-timeout')
            ok = (total_pkts>=MIN_PACKETS or total_bytes>=MIN_BYTES or f.get('dur',0.0)>=MIN_FLOW_DUR or exceptional)
            if not ok:
                ai_logger.info(f"DROP(low quality): key={key} pkts={total_pkts} bytes={total_bytes} dur={f.get('dur',0.0)} reason={f.get('close_reason')}")
                return

            f['attack_cat']=f.get('attack_cat',0); f['Label']=f.get('Label',0)
            payload={k:f.get(k,0) for k in NUSW_NB15_FEATURES}
            self._save_json(payload)

            try: self.send_queue.put(payload, timeout=1)
            except queue.Full: ai_logger.error("전송 큐 가득: payload drop")

        except Exception as e:
            ai_logger.error(f"finalize error: {e}")
            try: self.result_queue.put({"error": f"Error during flow finalization: {e}"})
            except: pass

    # ================== Sender ==================
    def _post_to_ai(self, payload):
        try:
            resp=requests.post(self.ai_endpoint_url, json=payload, timeout=5)
            if resp.status_code==202: self.result_queue.put(resp.json())
            else:
                ai_logger.error(f"AI 실패 code={resp.status_code}, resp={resp.text}")
                self.result_queue.put({"error": f"AI analysis failed with status code {resp.status_code}"})
        except requests.exceptions.RequestException as e:
            ai_logger.error(f"Flask 통신 오류: {e}")
            self.result_queue.put({"error": f"Error communicating with Flask app: {e}"})

    def _sender_worker(self):
        base=1.0/float(MAX_RPS)
        while True:
            it=self.send_queue.get()
            if it is None: break
            self._post_to_ai(it)
            jitter=1.0+random.uniform(-SEND_JITTER, SEND_JITTER)
            time.sleep(max(0.0, base*jitter))

    # ================== File / Scheduler / Lifecycle ==================
    def _save_json(self, data):
        ts=datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        path=os.path.join(SAVE_DIR, f"flow_data_{ts}.json")
        try:
            with open(path,'w',encoding='utf-8') as f: json.dump(data,f,ensure_ascii=False,indent=4)
            ai_logger.info(f"저장: {path}")
        except Exception as e: ai_logger.error(f"JSON 저장 오류: {e}")

    def _sweeper(self):
        if not self.is_running: return
        try: self._flush_ready_flows()
        finally:
            self.timer = threading.Timer(1.0, self._sweeper)
            self.timer.daemon=True; self.timer.start()

    def start(self):
        if self.is_running: return
        ai_logger.info("AI Request Sender 시작")
        self.is_running=True
        self.timer=threading.Timer(1.0, self._sweeper); self.timer.daemon=True; self.timer.start()
        self.sender_thread=threading.Thread(target=self._sender_worker, daemon=True); self.sender_thread.start()

    def stop(self):
        if not self.is_running: return
        ai_logger.info("AI Request Sender 중지"); self.is_running=False
        if self.timer: self.timer.cancel(); self.timer=None

        with self.lock:
            keys=list(self.flows.keys())
        for k in keys: self._mark_closed(k,'stop')

        with self.lock:
            pkeys=list(self._pending_close.keys())
        for key in pkeys:
            with self.lock:
                item=self._pending_close.pop(key,None)
            if item: self._finalize_and_queue(item['flow'], key)

        try: self.send_queue.put(None, timeout=1)
        except queue.Full: pass
        if self.sender_thread: self.sender_thread.join(timeout=3); self.sender_thread=None
        ai_logger.info("정상 종료")

    def process_pcap(self, pcap_path, count=0):
        from scapy.all import PcapReader
        ai_logger.info(f"[PCAP-READ] {pcap_path}")
        n=0
        with PcapReader(pcap_path) as pr:
            for pkt in pr:
                try:
                    self.process_packet(pkt); n+=1
                    if count and n>=count: break
                except Exception as e:
                    ai_logger.error(f"pcap 처리 오류: {e}")
        self._flush_ready_flows()
        time.sleep(LINGER_AFTER_CLOSE + 0.1)
        self._flush_ready_flows()
