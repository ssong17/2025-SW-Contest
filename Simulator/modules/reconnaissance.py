# modules/reconnaissance.py

import threading
import queue
import logging
import time
import json
import subprocess
import os
from urllib.parse import urlparse
import requests # requests 라이브러리 추가 (HTTP 통신용)
import nmap # nmap 라이브러리 추가 (포트 스캔용 - 'pip install python-nmap' 필요)


# --- ModuleQueueHandler 클래스 정의 ---
# 이 클래스는 로깅 메시지를 특정 큐에 넣는 역할을 합니다.
# 다른 코드에서 사용하기 전에 미리 정의되어야 합니다.
class ModuleQueueHandler(logging.Handler):
    def __init__(self, q):
        super().__init__()
        self.queue = q
        # 핸들러에 포맷터를 직접 설정합니다.
        self.formatter = logging.Formatter('[%(asctime)s/%(name)s]%(levelname)s-%(message)s') 

    def emit(self, record):
        try:
            # 로그 레코드를 포맷터로 포맷한 후 큐에 넣습니다.
            log_entry = {
                'level': record.levelname,
                'message': self.format(record), # 포맷터가 적용된 메시지
                'timestamp': self.formatTime(record, '%Y-%m-%d %H:%M:%S') # 지정된 시간 형식
            }
            self.queue.put(log_entry)
        except Exception:
            # 예외 발생 시 로깅 시스템의 기본 에러 핸들러 호출
            self.handleError(record)


# --- 모듈 전역 로거 설정 ---
logger = logging.getLogger('Reconnaissance')
logger.setLevel(logging.INFO) # 로깅 레벨 설정

# 로그 디렉토리 생성 (없는 경우)
log_dir = 'Simulator_Logs' 
if not os.path.exists(log_dir):
    os.makedirs(log_dir)
    
# 파일 핸들러 (로그 메시지 파일에 기록)
# 주의: file_handler의 포맷터를 설정했음에도 불구하고,
# console_handler에도 동일한 file_handler.setFormatter를 호출하고 있습니다.
# console_handler에도 console_handler.setFormatter를 사용해야 합니다.
file_handler = logging.FileHandler(os.path.join(log_dir, 'Reconnaissance.log'))
file_handler.setFormatter(logging.Formatter('[%(asctime)s/%(name)s]%(levelname)s-%(message)s'))
logger.addHandler(file_handler)

# 콘솔 핸들러 (로그 메시지 콘솔에 기록)
console_handler = logging.StreamHandler()
console_handler.setFormatter(logging.Formatter('[%(asctime)s/%(name)s]%(levelname)s-%(message)s')) # console_handler에 대한 포맷터 설정
logger.addHandler(console_handler)

# --- Reconnaissance 클래스 정의 ---
# 클래스 이름이 요청에 따라 'ReconnaissanceAttacks'가 아닌 'Reconnaissance'로 유지됩니다.
class Reconnaissance: 
    """
    Juice Shop과 같은 웹 애플리케이션을 대상으로 일반적인 정찰 공격을 수행하는 클래스입니다.
    """
    # stop_event와 log_queue 인자를 __init__에 추가
    def __init__(self, target: str, stop_event: threading.Event, log_queue: queue.Queue): 
        self.target = target # 대상 주소
        # target 파싱해서 URL을 구성하는 scheme, netloc, path, params, query, farment 정보 추출
        self.parsed_target = urlparse(self.target)
        self.host = self.parsed_target.hostname # 호스트 이름 추출
        self.port = self.parsed_target.port if self.parsed_target.port else \
                    (443 if self.parsed_target.scheme == 'https' else 80) # 포트 번호 추출 (기본값 설정)
        self.nm = nmap.PortScanner() # PortScanner 인스턴스 생성
        
        # SecLists 경로 설정: 실제 환경에 맞게 수정 필요 (예: Windows, Linux/WSL)
        # Linux/WSL 예시: /usr/share/seclists/Discovery/Web-Content/common.txt
        # Windows 예시: C:\\Users\\사용자명\\SecLists\\Discovery\\Web-Content\\common.txt
        self.gobuster_wordlist_path = os.path.expanduser("~/.seclists/Discovery/Web-Content/common.txt") 
        
        # 스레드 제어 및 로깅 큐 인스턴스 변수로 저장
        self._stop_event = stop_event 
        self._log_queue = log_queue 
        
    def _log(self, type: str, status: str, details: str, level=logging.INFO): # 로그 기록
        """
        정찰 활동의 현재 상태와 상세 정보를 로깅 시스템을 통해 기록합니다.
        ModuleQueueHandler가 이 메시지를 큐로 전달합니다.
        """
        log_message = f"[{type}] Target: {self.target} | Status: {status} | Details: {details}"
        # logger.info(level, log_message) -> logger.log(level, log_message)로 수정
        # logger.info()는 INFO 레벨에만 사용되며, 동적으로 level을 변경하려면 logger.log()를 사용해야 합니다.
        logger.log(level, log_message) 
    
    def run(self, recon_types: list, port_range: str = None): # 실행 함수
        result = {}
        
        # 정찰 중지 이벤트 확인
        if self._stop_event.is_set():
            self._log("Run Command", "Stopped", "정찰 중지 요청됨.")
            return {"status": "stopped", "message": "Reconnaissance stopped by user."}

        # http 정찰이 요청되고, scheme이 http, https와 같이 유효한 경우 실행
        if 'http_reconnaissance' in recon_types and self.parsed_target and self.parsed_target.scheme in ['http', 'https']:
            self._log("Run Command", "Execute", "HTTP Reconnaissance 실행")
            result['http_reconnaissance'] = self.http_reconnaissance()
            if self._stop_event.is_set(): return {"status": "stopped", "message": "Reconnaissance stopped by user."}
            
        if 'port_scan' in recon_types: # port scan이 요청 된 경우
            self._log("Run Command", "Execute", "Port Scan 실행")
            result['port_scan'] = self.port_scan(port_range)
            if self._stop_event.is_set(): return {"status": "stopped", "message": "Reconnaissance stopped by user."}
            
        if 'os_fingerprinting' in recon_types: # OS fingerpirnting이 요청된 경우
            self._log("Run Command", "Execute", "OS Fingerprinting 실행")
            result['os_fingerprinting'] = self.os_fingerprinting(port_range)
            if self._stop_event.is_set(): return {"status": "stopped", "message": "Reconnaissance stopped by user."}
        
        return result
        
    def http_reconnaissance(self): # HTTP Reconnaissance
        result = {}
        # target URL 조합 (scheme, host, port를 사용하여 완벽한 URL 구성)
        base_url = f"{self.parsed_target.scheme}://{self.host}"
        if self.port and self.port not in [80, 443]: # 기본 포트가 아니면 포함
            base_url += f":{self.port}"
        base_url += self.parsed_target.path if self.parsed_target.path else '/' # 경로가 없으면 '/' 추가

        # 유효하지 않은 HTTP(s) URL 초기 검사
        if not self.parsed_target or self.parsed_target.scheme not in ['http', 'https']:
            self._log("HTTP Reconnaissance", "Failed", "유효한 HTTP(s) URL이 제공되지 않았음")
            return {"error": "Invalid HTTP(s) target URL for reconnaissance."}
        
        self._log("HTTP Reconnaissance", "Start", f"HTTP 정찰 시작 대상: {base_url}")
        
        # 1. HTTP 헤더 분석 (requests library)
        try: 
            # Head 요청으로 Head만 가져오기 + Redirection 추적
            header_response = requests.head(base_url, timeout=5, allow_redirects=True)
            result['headers'] = dict(header_response.headers)
            self._log("HTTP Reconnaissance", "Info", "헤더 정보 수집 완료")
            
            # CSP Header 발견 시 Security Policy 힌트 제공
            if 'Content-Security-Policy' in header_response.headers:
                self._log("HTTP Reconnaissance", "Info", "CSP 헤더 발견", level=logging.DEBUG)
                
        except requests.exceptions.RequestException as e:
            result['headers'] = {'error': f"헤더 정보 수집 실패 [{str(e)}]"}
            self._log("HTTP Reconnaissance", "Error", f"헤더 수집 오류 : {e}")
            
        except Exception as e:
            result['headers'] = {"error": f"헤더 분석 실패: {str(e)}"}
            self._log("HTTP Reconnaissance", "Error", f"헤더 분석 오류 : {e}")

        if self._stop_event.is_set(): return {"status": "stopped", "message": "Reconnaissance stopped by user."}

        # 2. 디렉토리/파일 brute-force (Gobuster)
        # wordlist_path는 클래스 초기화 시 설정됩니다.
        # ~ (틸드)는 os.path.expanduser를 통해 실제 홈 디렉토리 경로로 변환됩니다.
        wordlist_path = self.gobuster_wordlist_path 
        
        if not os.path.exists(wordlist_path): # 파일 경로가 존재하지 않는 경우
            self._log("HTTP Reconnaissance", "Warning", f"wordlist를 찾을 수 없습니다: {wordlist_path}")
            result['gobuster_finding'] = {"error": f"{wordlist_path}를 찾을 수 없습니다."}
        else:
            # gobuster wsl cmd 명령
            gobuster_cmd = [
                "gobuster", "dir",
                "-u", base_url,
                "-w", wordlist_path,
                "-x", "json,zip,log,sig,md,csv,txt,conf,bak,yml,yaml,env,sql,db,html,php,asp,aspx,jsp,xml,pdf,docx,xlsx,pptx",
                "-t", "15", # 스레드 수
                "-q" # 조용한 모드 (성공 결과만 출력)
            ]
            self._log("HTTP Reconnaissance", "Info", f"{base_url} 대상으로 Gobuster 실행 (wordlist path: {wordlist_path})")
            
            try:
                # check_output 대신 run을 사용하고 capture_output=True, text=True 설정
                gobuster_process = subprocess.run(gobuster_cmd, capture_output=True, text=True, timeout=300, check=True)
                gobuster_output = gobuster_process.stdout
                
                # Gobuster 출력 파싱 (상태 코드 200인 라인만 추출)
                found_paths = [line.split(' ')[0].strip() 
                                  for line in gobuster_output.splitlines() 
                                  if '(Status: 200)' in line] # 이 부분은 Gobuster의 실제 출력 포맷에 따라 조정 필요
                result['gobuster_finding'] = found_paths
                self._log("HTTP Reconnaissance", "Info", f"Gobuster로 발견된 유효 경로 {len(found_paths)}개")
                
                if found_paths:
                    self._log("HTTP Reconnaissance", "Info", f"발견된 경로 목록: \n{json.dumps(found_paths, indent=2)}")
                else:
                    self._log("HTTP Reconnaissance", "Info", "Gobuster Scan 결과 유효한 경로를 찾지 못함.") 
                    
            except FileNotFoundError:
                result['gobuster_finding'] = {'error': "Gobuster 실행 파일이 존재하지 않습니다. 설치 여부를 확인해주세요."}
                self._log('HTTP Reconnaissance', "Error", "Gobuster를 찾을 수 없습니다.")
            except subprocess.TimeoutExpired:
                result['gobuster_finding'] = {"error": "Gobuster 실행 시간이 초과되었습니다."}
                self._log("HTTP Reconnaissance", "Error", "Gobuster 실행 시간 초과")
            except subprocess.CalledProcessError as e:
                # check=True로 설정했기 때문에 에러 발생 시 CalledProcessError가 발생하며 stderr에 에러 메시지가 담깁니다.
                result['gobuster_finding'] = {"error": f"Gobuster 실행 중 오류 발생: {e.stderr.strip()}"}
                self._log("HTTP Reconnaissance", "Error", f"Gobuster 실행 실패: {e.stderr.strip()}")
            except Exception as e:
                result['gobuster_finding'] = {"error": f"Gobuster 실행 중 알 수 없는 오류 발생: {str(e)}"}
                self._log("HTTP Reconnaissance", "Error", f"Gobuster 실행 중 예상치 못한 오류: {e}")

        if self._stop_event.is_set(): return {"status": "stopped", "message": "Reconnaissance stopped by user."}

        # 3. 웹 서버 취약점 및 설정 오류 스캔 (Nikto)
        try:
            # Nikto 명령. "-o -"는 표준 출력으로 JSON 포맷을 내보냅니다.
            nikto_cmd = ['nikto', "-h", base_url, "-Format", "json", "-o", "-"]
            self._log("HTTP Reconnaissance", "Info", f"{base_url}을 대상으로 Nikto 실행")
            
            # subprocess.run 사용. check=True로 에러 발생 시 예외 발생.
            nikto_process = subprocess.run(nikto_cmd, capture_output=True, text=True, timeout=180, check=True)
            nikto_output = nikto_process.stdout

            nikto_findings = [] # 결과 저장
            
            # 줄 단위로 파싱
            for line in nikto_output.splitlines():
                if line.strip().startswith('{') and line.strip().endswith('}'):
                    try:
                        nikto_findings.append(json.loads(line))
                    except json.JSONDecodeError:
                        self._log("HTTP Reconnaissance", "Warning", f"Nikto 결과 출력 중 유효하지 않은 JSON 라인 발견: {line.strip()}")
                        continue
            result['nikto_finding'] = nikto_findings
            self._log("HTTP Reconnaissance", "Info", f"Nikto 탐지 결과: {len(nikto_findings)}개 항목")
            
            # Nikto 탐지 결과 중 주요 메시지만 추출하여 로깅
            if nikto_findings:
                summarized_findings = [finding.get('description', 'N/A') for finding in nikto_findings]
                self._log("HTTP Reconnaissance", "Info", f"Nikto Scan 결과 다음과 같은 경고 메시지를 탐지했습니다.: \n{json.dumps(summarized_findings, indent=2)}")
            else:
                self._log("HTTP Reconnaissance", "Info", "Nikto Scan 결과 특별한 경고 메시지를 찾지 못했습니다.")
                
        except FileNotFoundError: 
            result['nikto_finding'] = {"error": "Nikto 실행 파일이 없습니다. 설치 여부를 확인해주세요."}
            self._log("HTTP Reconnaissance", "Error", "Nikto를 찾을 수 없습니다.")
        except subprocess.TimeoutExpired:
            result['nikto_finding'] = {"error": "Nikto 실행 시간이 초과되었습니다."}
            self._log("HTTP Reconnaissance", "Error", "Nikto 시간 초과")
        except subprocess.CalledProcessError as e:
            result['nikto_finding'] = {"error": f"Nikto 실행 중 오류 발생: {e.stderr.strip()}"}
            self._log("HTTP Reconnaissance", "Error", f"Nikto 실행 실패: {e.stderr.strip()}")
        except Exception as e:
            result['nikto_finding'] = {"error": f"Nikto 실행 중 알 수 없는 오류 발생: {str(e)}"}
            self._log("HTTP Reconnaissance", "Error", f"Nikto 실행 중 예상치 못한 오류: {e}")
            
        self._log("HTTP Reconnaissance", "Complete", f"HTTP Reconnaissance 완료: {base_url}") 
        return result
        
    def port_scan(self, port_range: str = None) -> dict: # Port Scan Reconnaissance 
        """
        Nmap을 사용하여 대상 호스트의 포트를 스캔합니다.
        """
        if not self.host:
            self._log("Port Scan", "Failed", "유효한 호스트 이름이 없습니다.")
            return {"error": "No valid host for port scanning."}

        self._log("Port Scan", "Start", f"대상 {self.host} 포트 스캔 시작 (범위: {port_range if port_range else '기본 포트'})")
        
        scan_ports = port_range if port_range else '1-1000' # 기본 포트 범위
        
        try:
            # -T4: 빠른 실행, -F: 자주 사용되는 1000개 포트 (또는 지정된 포트 범위), -sV: 서비스/버전 감지
            self.nm.scan(self.host, scan_ports, arguments='-T4 -sV')
            scan_result = {}
            if self.host in self.nm.all_hosts():
                for proto in self.nm[self.host].all_protocols():
                    lport = self.nm[self.host][proto].keys()
                    for port in sorted(lport):
                        port_info = self.nm[self.host][proto][port]
                        scan_result[f"{port}/{proto}"] = {
                            'state': port_info['state'],
                            'name': port_info['name'],
                            'product': port_info.get('product', ''),
                            'version': port_info.get('version', '')
                        }
            
            self._log("Port Scan", "Complete", f"포트 스캔 완료. 열린 포트: {len(scan_result)}개")
            if scan_result:
                self._log("Port Scan", "Info", f"스캔 결과: \n{json.dumps(scan_result, indent=2)}")
            else:
                self._log("Port Scan", "Info", "열린 포트 없음.")
            return scan_result

        except nmap.PortScannerError as e:
            self._log("Port Scan", "Error", f"Nmap 스캔 오류: {e}")
            return {"error": f"Nmap scanning failed: {str(e)}"}
        except Exception as e:
            self._log("Port Scan", "Error", f"포트 스캔 중 예상치 못한 오류: {e}")
            return {"error": f"An unexpected error occurred during port scan: {str(e)}"}


    def os_fingerprinting(self, port_range: str = None) -> dict:
        """
        Nmap을 사용하여 대상 호스트의 OS를 추측합니다.
        """
        if not self.host:
            self._log("OS Fingerprinting", "Failed", "유효한 호스트 이름이 없습니다.")
            return {"error": "No valid host for OS fingerprinting."}

        self._log("OS Fingerprinting", "Start", f"대상 {self.host} OS 지문 인식 시작")
        
        try:
            # -O: OS 감지, -sS: SYN 스캔 (권한 필요), -p: 특정 포트 (필요한 경우)
            # 여기서는 -sS 대신 기본 포트 스캔 방식으로 OS 감지를 시도합니다.
            # OS 감지는 서비스 감지 (-sV)와 함께 사용하는 경우가 많습니다.
            # 하지만 간단한 구현을 위해 -O만 사용하고, 특정 포트가 필요하다면 추가.
            # Nmap OS 감지는 root/관리자 권한을 필요로 할 수 있습니다.
            
            # Python-nmap에서 OS 감지는 nm.scan()의 'arguments'에 '-O'를 추가하면 됩니다.
            # 단, 이 경우 raw socket을 사용하므로, 실행하는 환경에서 Nmap이 적절한 권한을 가지고 있어야 합니다.
            # 예: sudo nmap -O <host>
            # 이 파이썬 스크립트가 sudo 권한으로 실행되지 않는다면 OS 감지 결과가 정확하지 않거나 실패할 수 있습니다.
            
            # 포트 스캔 결과를 재사용하거나, OS 감지를 위한 별도 스캔을 수행할 수 있습니다.
            # 여기서는 포트 스캔이 이미 서비스 감지를 포함하도록 되어 있으므로,
            # 포트 스캔 결과에서 OS 정보를 추출하거나, -O 옵션을 추가하여 다시 스캔할 수 있습니다.
            # 명확하게 OS 감지만 수행하도록 새로운 Nmap 스캔을 수행합니다.
            
            scan_ports = port_range if port_range else '22,80,443' # OS 감지에 유용한 포트
            
            self.nm.scan(self.host, scan_ports, arguments='-O') # -O: OS 감지 옵션
            
            os_info = {}
            if self.host in self.nm.all_hosts():
                if 'osmatch' in self.nm[self.host]:
                    os_matches = self.nm[self.host]['osmatch']
                    if os_matches:
                        for os_match in os_matches:
                            os_info[os_match['name']] = os_match['accuracy']
                        self._log("OS Fingerprinting", "Complete", f"OS 지문 인식 완료. 추정 OS: {json.dumps(os_info)}")
                    else:
                        self._log("OS Fingerprinting", "Info", "OS를 추정할 수 없습니다.")
                else:
                    self._log("OS Fingerprinting", "Info", "OS 감지 정보 없음. (Nmap 권한 문제일 수 있음)")
            
            return {"os_fingerprinting": os_info if os_info else "No OS detected or insufficient permissions."}

        except nmap.PortScannerError as e:
            self._log("OS Fingerprinting", "Error", f"Nmap OS 감지 오류: {e}")
            return {"error": f"Nmap OS fingerprinting failed: {str(e)}"}
        except Exception as e:
            self._log("OS Fingerprinting", "Error", f"OS 지문 인식 중 예상치 못한 오류: {e}")
            return {"error": f"An unexpected error occurred during OS fingerprinting: {str(e)}"}


# --- 모듈 전역 상태 변수 ---
# Reconnaissance 인스턴스, 정찰 스레드, 중지 이벤트, 로그 메시지 큐
_recon_instance = None 
_recon_thread = None   
_stop_event = threading.Event() 
_log_queue = queue.Queue() 

# --- 로거 설정 (이 모듈에서 발생하는 로그를 _log_queue로 보냄) ---
# 기존 StreamHandler와 FileHandler는 위에서 이미 추가되었으므로 여기서는 QueueHandler만 다룹니다.
# QueueHandler는 중복 추가를 막기 위해 이미 있는지 확인합니다.
found_queue_handler = False
for handler in list(logger.handlers): # 전역 logger 변수를 사용
    if isinstance(handler, ModuleQueueHandler) and handler.queue is _log_queue:
        found_queue_handler = True
        break
if not found_queue_handler: 
    logger.addHandler(ModuleQueueHandler(_log_queue)) # ModuleQueueHandler 추가
# logger.setLevel(logging.INFO) # 위에서 이미 설정되었으므로 중복.


# --- 헬퍼 함수: 정찰 스레드에서 실행될 실제 로직 ---
def _run_recon_in_thread(target_url, stop_event, log_queue):
    global _recon_instance
    logger.info(f"정찰 스레드 시작: 대상 {target_url}") # recon_logger 대신 logger 사용
    try:
        # Reconnaissance 인스턴스 생성 시 stop_event와 log_queue를 전달
        _recon_instance = Reconnaissance(target_url, stop_event, log_queue) # 클래스 이름 수정 반영
        # 모든 정찰 유형을 실행하도록 설정. 필요에 따라 recon_types를 파라미터로 받을 수 있음.
        results = _recon_instance.run(recon_types=['http_reconnaissance', 'port_scan', 'os_fingerprinting'])
        
        # 완료 메시지를 큐에 추가 (event: 'complete'로 보냄)
        log_queue.put({'event': 'complete', 'data': results})
        logger.info(f"정찰 스레드 완료: 대상 {target_url}") # recon_logger 대신 logger 사용
    except Exception as e:
        logger.error(f"정찰 스레드 오류 발생: {e}", exc_info=True) # recon_logger 대신 logger 사용
        log_queue.put({'event': 'error', 'data': {'message': str(e)}})
    finally:
        _recon_instance = None # 인스턴스 초기화


# --- routes.py에서 호출할 함수들 (모듈의 공개 인터페이스) ---

def is_crawler_running():
    """정찰 크롤러가 현재 실행 중인지 확인합니다."""
    global _recon_thread
    return _recon_thread is not None and _recon_thread.is_alive()

def start_reconnaissance_crawler(target_url: str):
    """정찰 크롤링을 시작합니다."""
    global _recon_thread, _recon_instance # _recon_instance도 전역으로 관리하여 중지 시 접근 가능하도록
    if is_crawler_running():
        return False, "Reconnaissance is already running."

    _stop_event.clear() # 이전 실행의 중지 이벤트 초기화
    # 큐 비우기 (이전 로그가 남아있지 않도록)
    while not _log_queue.empty():
        try:
            _log_queue.get_nowait()
        except queue.Empty:
            break

    # 새 스레드 시작
    _recon_thread = threading.Thread(target=_run_recon_in_thread, args=(target_url, _stop_event, _log_queue))
    _recon_thread.daemon = True # 메인 스레드가 종료되면 함께 종료되도록 데몬 스레드로 설정
    _recon_thread.start()
    logger.info(f"정찰 크롤러 시작됨: 대상 {target_url}") # recon_logger 대신 logger 사용
    return True, "Reconnaissance started successfully."

def stop_reconnaissance_crawler():
    """정찰 크롤링을 중지합니다."""
    global _recon_thread
    if not is_crawler_running():
        return False, "No reconnaissance is currently running."

    _stop_event.set() # 중지 신호 보내기
    logger.info("정찰 중지 요청됨. 스레드 종료 대기 중...") # recon_logger 대신 logger 사용
    # 스레드가 종료될 때까지 최대 10초 대기
    _recon_thread.join(timeout=10) 
    
    if _recon_thread.is_alive():
        logger.warning("정찰 스레드가 지정된 시간 내에 종료되지 않았습니다. 강제 종료 시도.") # recon_logger 대신 logger 사용
        # 여기에 강제 종료 로직 (subprocess.terminate() 등)을 추가할 수 있지만,
        # Nmap/Gobuster 같은 외부 프로세스는 _run_recon_in_thread 내부에서 이미 처리됩니다.
        return False, "Reconnaissance thread did not terminate cleanly. It might still be running in background."
    else:
        logger.info("정찰 스레드가 성공적으로 중지되었습니다.") # recon_logger 대신 logger 사용
        _recon_thread = None # 스레드 참조 해제
        return True, "Reconnaissance stopped successfully."

def get_reconnaissance_sse_generator():
    """SSE 스트림을 위한 제너레이터를 반환합니다."""
    while True:
        # 정찰 스레드가 종료되었고 큐가 비어있고 더 이상 실행 중이 아니면 스트림 종료
        if (_stop_event.is_set() and _log_queue.empty() and not is_crawler_running()):
            logger.info("정찰 SSE 스트림 종료.") # recon_logger 대신 logger 사용
            break
        try:
            # 큐에서 로그 메시지 가져오기 (1초 대기). 큐가 비어있으면 queue.Empty 예외 발생
            log_entry = _log_queue.get(timeout=1)
            # SSE 이벤트 형식으로 반환: `event: <type>\ndata: <JSON_STRING>\n\n`
            event_type = log_entry.get('event', 'log') # 기본 이벤트 타입은 'log'
            event_data = log_entry.get('data', log_entry) # 'data' 필드가 있다면 사용, 없으면 전체 로그 엔트리 사용
            yield f"event: {event_type}\ndata: {json.dumps(event_data)}\n\n"
        except queue.Empty:
            # 큐가 비어있을 경우, 클라이언트 연결 유지를 위해 짧은 대기 후 다음 루프를 계속합니다.
            pass
        except Exception as e:
            logger.error(f"정찰 SSE 스트림 중 오류: {e}", exc_info=True) # recon_logger 대신 logger 사용
            yield f"event: error\ndata: {json.dumps({'message': str(e)})}\n\n"
            break
        time.sleep(0.05) # 짧은 지연을 주어 CPU 사용량 최적화