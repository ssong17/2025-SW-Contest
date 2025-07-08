# modules/analysis_module.py
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
import threading
import time
import json
from datetime import datetime
import queue
import logging
import re # 정규표현식 추가

# 로거 설정
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)
handler = logging.StreamHandler()
formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
handler.setFormatter(formatter)
logger.addHandler(handler)

# 전역 변수
_analysis_thread = None
_stop_analysis_event = threading.Event()
_analysis_message_queue = queue.Queue() # SSE 메시지 큐
_is_analysis_running = False # 분석기 상태 플래그

# --- SSE Stream Generator ---
def get_analysis_sse_generator():
    """
    SSE (Server-Sent Events) 스트림을 위한 제너레이터 함수.
    클라이언트에게 실시간으로 분석 데이터를 전송합니다.
    """
    while not _stop_analysis_event.is_set():
        try:
            message = _analysis_message_queue.get(timeout=1)
            yield f"data: {json.dumps(message)}\n\n"
        except queue.Empty:
            yield ":heartbeat\n\n"
        except Exception as e:
            logger.error(f"SSE generator error: {e}")
            break
    logger.info("Analysis SSE generator stopped.")

# --- Analysis Scanner Logic ---
class AnalysisScanner(threading.Thread):
    """
    지정된 URL에 대해 심층 분석(디렉토리 스캔, SQLi/XSS 패턴 스캔)을 수행하는 스레드.
    """
    def __init__(self, base_url, scan_type, message_queue_ref, stop_event_ref):
        super().__init__()
        self.base_url = base_url
        self.scan_type = scan_type
        self.message_queue = message_queue_ref
        self.stop_event = stop_event_ref
        self.session = requests.Session()
        self.results = {
            "paths": [],
            "vulnerabilities": [],
            "technologies": [],
            "logs": []
        }
        self.lock = threading.Lock()

        # 디렉토리 리스트 (주스샵 환경에 맞춰 추가/수정 필요)
        self.common_paths = [
            "/admin", "/robots.txt", "/.git/config", "/package.json", "/.well-known/security.txt",
            "/ftp", "/sitemap.xml", "/backup", "/uploads", "/node_modules", "/wp-admin",
            "/rest/user/login", "/api", "/data", "/assets", "/img", "/css", "/js"
        ]
        self.sqli_payloads = [
            "' OR '1'='1",
            "\" OR \"1\"=\"1",
            "admin'--",
            "admin'#",
            "1 OR 1=1",
            "' OR 1=1 --",
            "\" OR 1=1 --"
        ]
        self.xss_payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg/onload=alert('XSS')>",
            "\"'><script>alert('XSS')</script>"
        ]
        # SQL 오류 키워드 (소문자로 변환하여 비교)
        self.sqli_error_keywords = [
            "sqlstate", "mysql_error", "syntax error", "unclosed quotation mark", "near ''1''",
            "error in your sql syntax", "warning: mysql"
        ]
        # XSS 반사 확인 키워드 (페이로드 자체)
        self.xss_reflection_keywords = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg/onload=alert('XSS')>"
        ]

    def run(self):
        global _is_analysis_running
        _is_analysis_running = True
        self._send_status(f"Analysis started for {self.scan_type} scan.", "info")
        self.results = { # 분석 시작 전 결과 초기화
            "paths": [], "vulnerabilities": [], "technologies": [], "logs": []
        }

        try:
            if self.scan_type == "directory":
                self._scan_directories()
            elif self.scan_type == "vulnerability":
                self._scan_vulnerabilities()
            elif self.scan_type == "fingerprinting":
                self._scan_fingerprinting()
            else:
                self._send_status(f"Unknown scan type: {self.scan_type}", "error")
                return

            self._send_status("Analysis completed successfully.", "success")
        except Exception as e:
            self._send_status(f"Analysis failed: {e}", "error")
            logger.error(f"Analysis thread error: {e}", exc_info=True)
        finally:
            _is_analysis_running = False
            self.message_queue.put({"type": "status", "message": "completed"})
            logger.info("Analysis thread finished.")

    def _log_event(self, event_type, details):
        timestamp = datetime.now().isoformat()
        log_entry = {
            "timestamp": timestamp,
            "source_ip": "N/A", # 분석기 자체에서 source_ip는 웹 서버의 IP가 됨
            "attack_type": "Analysis",
            "event_type": event_type,
            "details": details
        }
        with self.lock:
            self.results["logs"].append(log_entry)
            self.message_queue.put({"type": "log", "data": log_entry})

    def _send_status(self, message, status_type="info"):
        self.message_queue.put({"type": "status", "message": message, "status_type": status_type})
        self._log_event("STATUS_UPDATE", {"message": message, "status_type": status_type})

    def _fetch_url(self, url, method='GET', data=None, headers=None):
        if self.stop_event.is_set():
            return None
        try:
            response = self.session.request(method, url, data=data, headers=headers, timeout=5, allow_redirects=True)
            response.raise_for_status()
            return response
        except requests.exceptions.RequestException as e:
            self._log_event("HTTP_REQUEST_ERROR", {"url": url, "error": str(e), "method": method})
            logger.warning(f"HTTP Request Error for {url} ({method}): {e}")
            return None

    def _scan_directories(self):
        self._send_status("Starting directory scanning...", "info")
        for path in self.common_paths:
            if self.stop_event.is_set():
                break
            full_url = urljoin(self.base_url, path)
            response = self._fetch_url(full_url)
            if response:
                path_info = {
                    "url": full_url,
                    "status_code": response.status_code,
                    "body_length": len(response.content),
                    "timestamp": datetime.now().isoformat()
                }
                with self.lock:
                    self.results["paths"].append(path_info)
                    self.message_queue.put({"type": "path_found", "data": path_info})
                self._log_event("PATH_SCANNED", path_info)
            time.sleep(0.1) # 딜레이

    def _scan_vulnerabilities(self):
        self._send_status("Starting vulnerability scanning (SQLi/XSS)...", "info")
        # SQL Injection 탐지
        login_path = urljoin(self.base_url, "/rest/user/login") # Juice Shop 로그인 경로 예시
        search_path = urljoin(self.base_url, "/rest/products/search") # Juice Shop 검색 경로 예시

        # 로그인 필드 SQLi (POST 요청)
        self._send_status(f"Testing SQLi on login form: {login_path}", "info")
        for payload in self.sqli_payloads:
            if self.stop_event.is_set(): break
            data = {"email": f"test{payload}", "password": "password"} # 예시
            response = self._fetch_url(login_path, method='POST', data=json.dumps(data), headers={'Content-Type': 'application/json'})
            if response:
                self._check_sqli(response, login_path, payload, "POST", data)
            time.sleep(0.05)

        # 검색 필드 SQLi (GET 요청)
        self._send_status(f"Testing SQLi on search field: {search_path}", "info")
        for payload in self.sqli_payloads:
            if self.stop_event.is_set(): break
            search_url = f"{search_path}?q={payload}"
            response = self._fetch_url(search_url)
            if response:
                self._check_sqli(response, search_url, payload, "GET", None)
            time.sleep(0.05)

        # XSS 탐지 (주스샵 검색 필드 예시)
        self._send_status(f"Testing XSS on search field: {search_path}", "info")
        for payload in self.xss_payloads:
            if self.stop_event.is_set(): break
            xss_url = f"{search_path}?q={payload}"
            response = self._fetch_url(xss_url)
            if response:
                self._check_xss(response, xss_url, payload, "GET", None)
            time.sleep(0.05)


    def _check_sqli(self, response, url, payload, method, request_body):
        response_text_lower = response.text.lower()
        vulnerable = False
        detected_keyword = "N/A"
        for keyword in self.sqli_error_keywords:
            if keyword in response_text_lower:
                vulnerable = True
                detected_keyword = keyword
                break

        vuln_info = {
            "url": url,
            "vulnerability_type": "SQL Injection",
            "detected": vulnerable,
            "payload_used": payload,
            "request_method": method,
            "request_body": request_body if request_body else "N/A",
            "response_code": response.status_code,
            "response_body_snippet": response.text[:500], # 처음 500자
            "detected_keyword": detected_keyword,
            "timestamp": datetime.now().isoformat()
        }
        with self.lock:
            self.results["vulnerabilities"].append(vuln_info)
            self.message_queue.put({"type": "vulnerability", "data": vuln_info})
        self._log_event("SQLI_SCAN_RESULT", vuln_info)


    def _check_xss(self, response, url, payload, method, request_body):
        response_text = response.text # XSS는 대소문자 구분이 중요할 수 있음
        vulnerable = False
        reflected_payload = "N/A"
        # 응답 본문에 페이로드가 인코딩 없이 반영되었는지 확인
        for xss_payload_check in self.xss_reflection_keywords:
            if xss_payload_check in response_text:
                vulnerable = True
                reflected_payload = xss_payload_check
                break

        vuln_info = {
            "url": url,
            "vulnerability_type": "Cross-Site Scripting (XSS)",
            "detected": vulnerable,
            "payload_used": payload,
            "request_method": method,
            "request_body": request_body if request_body else "N/A",
            "response_code": response.status_code,
            "response_body_snippet": response.text[:500],
            "reflected_payload_snippet": reflected_payload,
            "timestamp": datetime.now().isoformat()
        }
        with self.lock:
            self.results["vulnerabilities"].append(vuln_info)
            self.message_queue.put({"type": "vulnerability", "data": vuln_info})
        self._log_event("XSS_SCAN_RESULT", vuln_info)

    def _scan_fingerprinting(self):
        self._send_status("Starting technology fingerprinting...", "info")
        # 특정 경로 접근 시도 (Juice Shop 예시)
        tech_checks = {
            "WordPress": "/wp-admin/install.php",
            "Node.js (likely)": "/node_modules/express/package.json",
            "AngularJS": "/vendor/angular.min.js", # Juice Shop이 Angular를 사용
            "MySQL (likely)": "/phpmyadmin", # 일반적인 PHP/MySQL 스택
        }

        for tech, path in tech_checks.items():
            if self.stop_event.is_set():
                break
            full_url = urljoin(self.base_url, path)
            response = self._fetch_url(full_url)
            if response and response.status_code == 200:
                tech_info = {
                    "url": full_url,
                    "technology": tech,
                    "status_code": response.status_code,
                    "body_snippet": response.text[:200],
                    "timestamp": datetime.now().isoformat(),
                    "confidence": "High"
                }
                with self.lock:
                    self.results["technologies"].append(tech_info)
                    self.message_queue.put({"type": "technology_found", "data": tech_info})
                self._log_event("TECHNOLOGY_DETECTED", tech_info)
            elif response and response.status_code in [403, 401]:
                 # 403이나 401도 해당 경로가 존재할 가능성을 시사
                 tech_info = {
                    "url": full_url,
                    "technology": tech,
                    "status_code": response.status_code,
                    "body_snippet": response.text[:200],
                    "timestamp": datetime.now().isoformat(),
                    "confidence": "Medium (path exists but access denied)"
                }
                 with self.lock:
                    self.results["technologies"].append(tech_info)
                    self.message_queue.put({"type": "technology_found", "data": tech_info})
                 self._log_event("TECHNOLOGY_DETECTED_POSSIBLE", tech_info)
            time.sleep(0.1)

# --- Public Functions for controlling the scanner ---
def start_analysis_scanner(target_url, scan_type):
    """
    분석 스캐닝 작업을 시작합니다.
    """
    global _analysis_thread, _is_analysis_running, _stop_analysis_event, _analysis_message_queue

    if _analysis_thread and _analysis_thread.is_alive():
        logger.info("Analysis scanner is already running.")
        return False, "Analysis scanner is already running."

    _stop_analysis_event.clear() # 정지 이벤트 초기화
    # 큐를 비워서 이전 데이터가 남지 않도록 함
    with _analysis_message_queue.mutex:
        _analysis_message_queue.queue.clear()

    _analysis_thread = AnalysisScanner(target_url, scan_type, _analysis_message_queue, _stop_analysis_event)
    _analysis_thread.start()
    logger.info(f"Analysis started for {target_url} with scan type: {scan_type}")
    return True, "Analysis started."

def stop_analysis_scanner():
    """
    분석 스캐닝 작업을 중지합니다.
    """
    global _analysis_thread, _is_analysis_running, _stop_analysis_event
    if _analysis_thread and _analysis_thread.is_alive():
        _stop_analysis_event.set() # 정지 이벤트 설정
        logger.info("Analysis stopping signal sent.")
        return True, "Analysis stopping."
    else:
        logger.info("Analysis scanner is not running.")
        return False, "Analysis scanner is not running."

def is_analysis_running():
    """
    현재 분석 스캐너가 실행 중인지 여부를 반환합니다.
    """
    global _is_analysis_running
    return _is_analysis_running