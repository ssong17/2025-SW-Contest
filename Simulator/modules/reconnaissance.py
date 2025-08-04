# modules/reconnaissance.py
import threading
import queue
import logging
import time
import json
import subprocess
import os
from urllib.parse import urlparse
import requests
import nmap

from Simulator.utils.logging_manager import setup_logging, shared_queue

logger = setup_logging(name='Reconnaissance', file_logging=True)

class Reconnaissance: 
    def __init__(self, target: str):
        self.target = target
        self.parsed_target = urlparse(self.target)
        self.host = self.parsed_target.hostname
        self.port = self.parsed_target.port if self.parsed_target.port else \
                    (443 if self.parsed_target.scheme == 'https' else 80)
        self.nm = nmap.PortScanner()
        
        # wordlist 경로를 환경에 맞게 조정하세요.
        self.gobuster_wordlist_path = os.path.expanduser("~/SecLists/Discovery/Web-Content/common.txt")
        if not os.path.exists(self.gobuster_wordlist_path):
            self.gobuster_wordlist_path = os.path.join(os.path.dirname(__file__), "wordlists", "common.txt")
            if not os.path.exists(self.gobuster_wordlist_path):
                logger.error(f"Gobuster wordlist file not found at both paths: {os.path.expanduser('~/.seclists/Discovery/Web-Content/common.txt')} and {os.path.join(os.path.dirname(__file__), 'wordlists', 'common.txt')}")

    def _log(self, type: str, status: str, details: str, level=logging.INFO):
        log_message = f"[{type}] Target: {self.target} | Status: {status} | Details: {details}"
        logger.log(level, log_message) 
        log_entry = {
            'timestamp': time.strftime("%Y-%m-%d %H:%M:%S"),
            'level': logging.getLevelName(level),
            'type': type,
            'status': status,
            'details': details,
            'target': self.target
        }
        self.log_queue.put(log_entry)

    def run(self, stop_event: threading.Event, log_queue: queue.Queue, **args): 
        result = {}
        
        self.stop_event = stop_event
        self.log_queue = log_queue
        
        recon_types = args.get('reconTypes', [])
        gobuster_threads = args.get('gobuster_threads', 15)
        port_range = args.get('portRange', '1-1000')

        self._log("Run Command", "Execute", f"정찰 시작. recon types: {recon_types}")

        if self.stop_event.is_set():
            self._log("Run Command", "Stopped", "정찰 중지 요청됨.")
            return {"status": "stopped", "message": "Reconnaissance stopped by user."}

        if 'http_reconnaissance' in recon_types and self.parsed_target and self.parsed_target.scheme in ['http', 'https']:
            self._log("Run Command", "Execute", "HTTP Reconnaissance 실행")
            result['http_reconnaissance'] = self.http_reconnaissance(gobuster_threads)
            if self.stop_event.is_set(): return {"status": "stopped", "message": "Reconnaissance stopped by user."}

        if 'port_scan' in recon_types:
            self._log("Run Command", "Execute", "Port Scan 실행")
            result['port_scan'] = self.port_scan(port_range)
            if self.stop_event.is_set(): return {"status": "stopped", "message": "Reconnaissance stopped by user."}

        if 'os_fingerprinting' in recon_types:
            self._log("Run Command", "Execute", "OS Fingerprinting 실행")
            result['os_fingerprinting'] = self.os_fingerprinting(port_range)
            if self.stop_event.is_set(): return {"status": "stopped", "message": "Reconnaissance stopped by user."}

        return result
        
    def http_reconnaissance(self, threads: int = 15):
        result = {}
        base_url = f"{self.parsed_target.scheme}://{self.host}"
        if self.port and self.port not in [80, 443]:
            base_url += f":{self.port}"
        base_url += self.parsed_target.path if self.parsed_target.path else '/'

        if not self.parsed_target or self.parsed_target.scheme not in ['http', 'https']:
            self._log("HTTP Reconnaissance", "Failed", "유효한 HTTP(s) URL이 제공되지 않았음")
            return {"error": "Invalid HTTP(s) target URL for reconnaissance."}
        
        self._log("HTTP Reconnaissance", "Start", f"HTTP 정찰 시작 대상: {base_url}")
        
        if self.stop_event.is_set(): return {"status": "stopped", "message": "Reconnaissance stopped by user."}

        wordlist_path = self.gobuster_wordlist_path
        if not os.path.exists(wordlist_path):
            self._log("HTTP Reconnaissance", "Warning", f"wordlist를 찾을 수 없습니다: {wordlist_path}")
            result['gobuster_finding'] = {"error": f"{wordlist_path}를 찾을 수 없습니다."}
        else:
            gobuster_cmd = [
                "gobuster", "dir",
                "-u", base_url,
                "-w", wordlist_path,
                "-x", "json,zip,log,sig,md,csv,txt,conf,bak,yml,yaml,env,sql,db,html,php,asp,aspx,jsp,xml,pdf,docx,xlsx,pptx",
                "-t", str(threads),
                "-q"
            ]
            self._log("HTTP Reconnaissance", "Info", f"{base_url} 대상으로 Gobuster 실행 (wordlist path: {wordlist_path}, threads: {threads})")
                        
            try:
                gobuster_process = subprocess.run(gobuster_cmd, capture_output=True, text=True, timeout=300, check=True)
                gobuster_output = gobuster_process.stdout
                
                found_paths = [line.split(' ')[0].strip() 
                                 for line in gobuster_output.splitlines() 
                                 if '(Status: 200)' in line]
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
                result['gobuster_finding'] = {"error": f"Gobuster 실행 중 오류 발생: {e.stderr.strip()}"}
                self._log("HTTP Reconnaissance", "Error", f"Gobuster 실행 실패: {e.stderr.strip()}")
            except Exception as e:
                result['gobuster_finding'] = {"error": f"Gobuster 실행 중 알 수 없는 오류 발생: {str(e)}"}
                self._log("HTTP Reconnaissance", "Error", f"Gobuster 실행 중 예상치 못한 오류: {e}")

        if self.stop_event.is_set(): return {"status": "stopped", "message": "Reconnaissance stopped by user."}

        try:
            # Nikto 타임아웃은 기본값 180초로 유지
            nikto_cmd = ['nikto', "-h", base_url, "-Format", "json", "-o", "-"]
            self._log("HTTP Reconnaissance", "Info", f"{base_url}을 대상으로 Nikto 실행")
            
            nikto_process = subprocess.run(nikto_cmd, capture_output=True, text=True, timeout=180, check=True)
            nikto_output = nikto_process.stdout

            nikto_findings = []
            for line in nikto_output.splitlines():
                if line.strip().startswith('{') and line.strip().endswith('}'):
                    try:
                        nikto_findings.append(json.loads(line))
                    except json.JSONDecodeError:
                        self._log("HTTP Reconnaissance", "Warning", f"Nikto 결과 출력 중 유효하지 않은 JSON 라인 발견: {line.strip()}")
                        continue
            result['nikto_finding'] = nikto_findings
            self._log("HTTP Reconnaissance", "Info", f"Nikto 탐지 결과: {len(nikto_findings)}개 항목")
            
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
        
    def port_scan(self, port_range: str = '1-1000') -> dict:
        if not self.host:
            self._log("Port Scan", "Failed", "유효한 호스트 이름이 없습니다.")
            return {"error": "No valid host for port scanning."}

        self._log("Port Scan", "Start", f"대상 {self.host} 포트 스캔 시작 (범위: {port_range if port_range else '기본 포트'})")
        
        # `port_range`가 `None` 또는 비어있는 문자열일 경우를 대비하여 기본값 재확인
        scan_ports = port_range if port_range else '1-1000'
        
        try:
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

    def os_fingerprinting(self, port_range: str = '22,80,443') -> dict:
        if not self.host:
            self._log("OS Fingerprinting", "Failed", "유효한 호스트 이름이 없습니다.")
            return {"error": "No valid host for OS fingerprinting."}

        self._log("OS Fingerprinting", "Start", f"대상 {self.host} OS 지문 인식 시작")
        
        try:
            # `port_range`가 `None` 또는 비어있는 문자열일 경우를 대비하여 기본값 재확인
            scan_ports = port_range if port_range else '22,80,443'
            
            self.nm.scan(self.host, scan_ports, arguments='-O')
            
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


# `attack_manager.py`에서 호출될 메인 실행 함수
def run_reconnaissance_module(stop_event: threading.Event, log_queue: queue.Queue, **args):
    target_url = args.get('target')
    
    if not target_url:
        log_queue.put({'event': 'error', 'data': {'message': "Target URL not provided."}})
        return {"status": "error", "message": "Target URL is missing."}
        
    try:
        # Reconnaissance 클래스 인스턴스 생성 시 target만 전달
        recon_instance = Reconnaissance(target=target_url)
    except ValueError as e:
        log_queue.put({'event': 'error', 'data': {'message': str(e)}})
        return {"status": "error", "message": str(e)}
    
    # run 함수에 stop_event와 log_queue를 전달
    return recon_instance.run(stop_event=stop_event, log_queue=log_queue, **args)

# `module_routes.py`에서 `MODULE_MAP`에 추가될 객체를 정의합니다.
class ReconnaissanceModule:
    # `ReconnaissanceModule.run` 메서드가 `attack_manager`에 전달됩니다.
    def run(self, stop_event: threading.Event, log_queue: queue.Queue, **args):
        # 이 메서드가 호출되면, 실제 로직이 담긴 `run_reconnaissance_module` 함수를 호출합니다.
        return run_reconnaissance_module(stop_event, log_queue, **args)

MODULE_MAP = {
    'reconnaissance': run_reconnaissance_module,
    # 다른 모듈들도 추가 가능
}
