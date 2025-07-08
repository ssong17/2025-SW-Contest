# modules/fuzzer_module.py
import requests
import threading
import time
import json
from datetime import datetime
import queue
import logging
from urllib.parse import urlparse, urlencode
import random
from concurrent.futures import ThreadPoolExecutor, as_completed

logger = logging.getLogger(__name__)

# 전역 변수
_fuzzer_thread = None
_stop_fuzzer_event = threading.Event()
_fuzzer_message_queue = queue.Queue() # SSE 메시지 큐
_is_fuzzer_running = False # Fuzzer 상태 플래그

# --- Fuzzing Payloads ---
COMMON_FUZZ_PAYLOADS = [
    # SQL Injection
    "' OR 1=1 --",
    "' UNION SELECT NULL, NULL, NULL --",
    "admin'--",
    "'; DROP TABLE users;--",
    # XSS
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert('XSS')>",
    "';!--\"<XSS>=&{()}",
    # Path Traversal
    "../../../../etc/passwd",
    "../../../../windows/system.ini",
    "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    # Command Injection
    "| ls",
    "| whoami",
    "& dir",
    "; id",
    # Boundary/Special Characters
    "A"*2000, # Long string
    "0", "-1", "9999999999", # Numbers
    "!", "@", "#", "$", "%", "^", "&", "*", "(", ")", "-", "_", "+", "=", "[", "]", "{", "}", ";", ":", "'", "\"", ",", ".", "<", ">", "/", "?", "\\", "|", "~", "`",
    "NULL", "null", "undefined", # Null/undefined values
]

# --- SSE Stream Generator ---
def get_fuzzer_sse_generator():
    """
    SSE (Server-Sent Events) 스트림을 위한 제너레이터 함수.
    클라이언트에게 실시간으로 Fuzzer 데이터를 전송합니다.
    """
    while not _stop_fuzzer_event.is_set():
        try:
            message = _fuzzer_message_queue.get(timeout=1)
            yield f"data: {json.dumps(message)}\n\n"
        except queue.Empty:
            yield ":heartbeat\n\n"
        except Exception as e:
            logger.error(f"SSE generator error: {e}")
            break
    logger.info("Fuzzer SSE generator stopped.")

# --- Fuzzer Logic ---
class FuzzerScanner(threading.Thread):
    """
    지정된 URL 및 파라미터에 대해 퍼징 공격을 수행하는 스레드.
    """
    def __init__(self, target_url, method, fuzz_location, parameter_name, concurrent_requests, message_queue_ref, stop_event_ref):
        super().__init__()
        self.target_url = target_url
        self.method = method.upper() # GET or POST
        self.fuzz_location = fuzz_location # 'query_param' or 'post_body_form' or 'post_body_json'
        self.parameter_name = parameter_name
        self.concurrent_requests = concurrent_requests
        self.message_queue = message_queue_ref
        self.stop_event = stop_event_ref
        self.session = requests.Session() # 세션 재사용
        self.lock = threading.Lock() # 카운터 및 로그 업데이트를 위한 락

        self.total_attempts = 0
        self.successful_responses = 0
        self.error_responses = 0
        self.interesting_responses = 0
        self.fuzz_results = [] # 퍼징 시도 및 결과 저장

    def run(self):
        global _is_fuzzer_running
        _is_fuzzer_running = True

        self._send_status(f"Fuzzing started on {self.target_url} (Method: {self.method}, Location: {self.fuzz_location}, Param: {self.parameter_name}).", "info")
        
        self.total_attempts = 0
        self.successful_responses = 0
        self.error_responses = 0
        self.interesting_responses = 0
        self.fuzz_results = []

        try:
            self._execute_fuzzing()
            self._send_status("Fuzzing completed.", "success")
        except Exception as e:
            self._send_status(f"Fuzzing failed: {e}", "error")
            logger.error(f"Fuzzer thread error: {e}", exc_info=True)
        finally:
            _is_fuzzer_running = False
            self.message_queue.put({"type": "status", "message": "completed"})
            logger.info("Fuzzer thread finished.")

    def _execute_fuzzing(self):
        payloads = COMMON_FUZZ_PAYLOADS # 사용할 페이로드 목록

        with ThreadPoolExecutor(max_workers=self.concurrent_requests) as executor:
            futures = []
            for payload in payloads:
                if self.stop_event.is_set():
                    self._send_status("Fuzzing interrupted by user.", "info")
                    break
                
                future = executor.submit(self._send_fuzz_request, payload)
                futures.append(future)
            
            for future in as_completed(futures):
                if self.stop_event.is_set():
                    break
                # 결과는 _send_fuzz_request 내에서 처리되므로 여기서는 특별히 할 일 없음

    def _send_fuzz_request(self, payload):
        if self.stop_event.is_set():
            return

        with self.lock:
            self.total_attempts += 1

        url = self.target_url
        headers = {}
        data = None
        params = {}

        try:
            if self.method == 'GET':
                parsed_url = urlparse(self.target_url)
                # 기존 쿼리 파라미터를 유지하거나 덮어쓸 수 있도록
                current_query_params = dict(urlparse(self.target_url).query.split('&') for x in urlparse(self.target_url).query.split('&') if x)
                params = current_query_params
                
                if self.fuzz_location == 'query_param':
                    if self.parameter_name:
                        params[self.parameter_name] = payload
                    else: # 파라미터 이름이 없으면 임의의 파라미터에 주입 (덜 정확)
                        params['fuzz'] = payload # 또는 기존 파라미터에 무작위로 주입? (복잡도 상승)
                
                # 새로운 쿼리 문자열 생성
                query_string = urlencode(params)
                url = urljoin(self.target_url, parsed_url.path) + '?' + query_string if query_string else urljoin(self.target_url, parsed_url.path)
                response = self.session.get(url, timeout=10)

            elif self.method == 'POST':
                # POST 요청의 기본 바디를 가정 (예: {"param": "value"}) 또는 비어있음
                # 실제 앱에서는 요청을 스니핑해서 원본 바디를 재구성하는 것이 더 정확함.
                # 여기서는 간단하게 단일 파라미터를 가정합니다.
                
                if self.fuzz_location == 'post_body_form':
                    data = {self.parameter_name: payload}
                    headers['Content-Type'] = 'application/x-www-form-urlencoded'
                    response = self.session.post(url, data=data, headers=headers, timeout=10)
                elif self.fuzz_location == 'post_body_json':
                    try:
                        # 기존 JSON 바디가 있다면 파싱하여 수정
                        original_json = {} # 실제 앱에서는 원본 JSON 템플릿을 가져와야 함
                        original_json[self.parameter_name] = payload
                        data = json.dumps(original_json)
                        headers['Content-Type'] = 'application/json'
                        response = self.session.post(url, data=data, headers=headers, timeout=10)
                    except json.JSONDecodeError:
                        logger.warning("Could not parse original JSON body. Sending simple JSON.")
                        data = json.dumps({self.parameter_name: payload})
                        headers['Content-Type'] = 'application/json'
                        response = self.session.post(url, data=data, headers=headers, timeout=10)
                else:
                    response = self.session.post(url, timeout=10) # Fuzzing location not specified, send raw POST

            else:
                self._log_event("FUZZ_ERROR", {"message": f"Unsupported HTTP method: {self.method}"})
                with self.lock:
                    self.error_responses += 1
                self._update_counts()
                return

            status_code = response.status_code
            response_length = len(response.content)
            response_text = response.text[:500] # 처음 500자만 저장

            is_interesting = False
            # 흥미로운 응답 코드 확인
            if 500 <= status_code < 600 or status_code == 400 or status_code == 403:
                is_interesting = True
            # 응답 본문에서 오류 메시지 등 확인 (간단한 예시)
            if "error" in response_text.lower() or "exception" in response_text.lower() or "stack trace" in response_text.lower():
                is_interesting = True

            with self.lock:
                if is_interesting:
                    self.interesting_responses += 1
                    self.fuzz_results.append({
                        "timestamp": datetime.now().isoformat(),
                        "payload": payload,
                        "url": url,
                        "method": self.method,
                        "status_code": status_code,
                        "response_length": response_length,
                        "response_snippet": response_text,
                        "is_interesting": True
                    })
                    self._log_event("FUZZ_INTERESTING", {
                        "payload": payload,
                        "url": url,
                        "method": self.method,
                        "status_code": status_code,
                        "response_length": response_length,
                        "snippet": response_text[:100]
                    })
                else:
                    self.successful_responses += 1
                
                # 매 요청마다 전체 결과 테이블을 업데이트하는 대신, 흥미로운 결과만 보냄
                # 아니면 일정 주기로 전체 업데이트를 보내도록 로직 변경 가능
                if is_interesting: # 흥미로운 결과가 있을 때만 결과 테이블에 추가
                    self.message_queue.put({"type": "scan_result", "data": self.fuzz_results[-1]})
            
            self._update_counts()

        except requests.exceptions.RequestException as e:
            with self.lock:
                self.error_responses += 1
            self._log_event("FUZZ_REQUEST_ERROR", {
                "payload": payload,
                "url": url,
                "method": self.method,
                "error": str(e)
            })
            logger.warning(f"Fuzzing request error: {e}")
            self._update_counts()
        except Exception as e:
            with self.lock:
                self.error_responses += 1
            self._log_event("FUZZ_UNEXPECTED_ERROR", {
                "payload": payload,
                "url": url,
                "method": self.method,
                "error": str(e)
            })
            logger.error(f"Unexpected fuzzing error: {e}", exc_info=True)
            self._update_counts()

    def _update_counts(self):
        with self.lock:
            self.message_queue.put({
                "type": "counts_update",
                "data": {
                    "total": self.total_attempts,
                    "success": self.successful_responses,
                    "error": self.error_responses,
                    "interesting": self.interesting_responses,
                    "running": _is_fuzzer_running,
                    "timestamp": datetime.now().isoformat()
                }
            })

    def _log_event(self, event_type, details):
        timestamp = datetime.now().isoformat()
        log_entry = {
            "timestamp": timestamp,
            "source": "Fuzzer Module",
            "event_type": event_type,
            "details": details
        }
        self.message_queue.put({"type": "log", "data": log_entry})

    def _send_status(self, message, status_type="info"):
        self.message_queue.put({"type": "status", "message": message, "status_type": status_type})
        self._log_event("STATUS_UPDATE", {"message": message, "status_type": status_type})

# --- Public Functions for controlling the scanner ---
def start_fuzzer_scanner(target_url, method, fuzz_location, parameter_name, concurrent_requests):
    """
    Fuzzer 스캔 작업을 시작합니다.
    """
    global _fuzzer_thread, _is_fuzzer_running, _stop_fuzzer_event, _fuzzer_message_queue

    if _fuzzer_thread and _fuzzer_thread.is_alive():
        logger.info("Fuzzer scanner is already running.")
        return False, "Fuzzer scanner is already running."

    _stop_fuzzer_event.clear() # 정지 이벤트 초기화
    with _fuzzer_message_queue.mutex: # 큐를 비워서 이전 데이터가 남지 않도록 함
        _fuzzer_message_queue.queue.clear()

    _fuzzer_thread = FuzzerScanner(target_url, method, fuzz_location, parameter_name, concurrent_requests, _fuzzer_message_queue, _stop_fuzzer_event)
    _fuzzer_thread.start()
    logger.info(f"Fuzzing started for {target_url} with method {method} at {fuzz_location} on {parameter_name}")
    return True, "Fuzzing started."

def stop_fuzzer_scanner():
    """
    Fuzzer 스캔 작업을 중지합니다.
    """
    global _fuzzer_thread, _is_fuzzer_running, _stop_fuzzer_event
    if _fuzzer_thread and _fuzzer_thread.is_alive():
        _stop_fuzzer_event.set() # 정지 이벤트 설정
        logger.info("Fuzzer stopping signal sent.")
        return True, "Fuzzer stopping."
    else:
        logger.info("Fuzzer scanner is not running.")
        return False, "Fuzzer scanner is not running."

def is_fuzzer_running():
    """
    현재 Fuzzer 스캐너가 실행 중인지 여부를 반환합니다.
    """
    global _is_fuzzer_running
    return _is_fuzzer_running