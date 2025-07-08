# modules/reconnaissance_module.py
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs
import threading
import time
import json
from datetime import datetime
import queue
import logging

# 로거 설정 (Flask의 app.logger와 별개로 모듈 로깅)
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)
handler = logging.StreamHandler()
formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
handler.setFormatter(formatter)
logger.addHandler(handler)


# 전역 변수 (모듈 스코프에서 관리)
_crawler_thread = None
_stop_event = threading.Event()
_message_queue = queue.Queue() # SSE 메시지 큐
_is_running = False # 크롤러 상태 플래그

# --- SSE Stream Generator ---
def get_reconnaissance_sse_generator():
    """
    SSE (Server-Sent Events) 스트림을 위한 제너레이터 함수.
    클라이언트에게 실시간으로 크롤링 데이터를 전송합니다.
    """
    while not _stop_event.is_set():
        try:
            # 큐에서 메시지를 가져옴 (타임아웃 설정으로 블로킹 방지)
            message = _message_queue.get(timeout=1)
            yield f"data: {json.dumps(message)}\n\n"
        except queue.Empty:
            # 큐가 비어있을 경우, 연결 유지를 위해 하트비트 전송
            yield ":heartbeat\n\n"
        except Exception as e:
            logger.error(f"SSE generator error: {e}")
            break
    logger.info("SSE generator stopped.")


# --- Reconnaissance Crawler Logic ---
class ReconnaissanceCrawler(threading.Thread):
    """
    지정된 URL을 크롤링하여 URL, 폼, HTTP 헤더 정보를 수집하는 스레드.
    """
    def __init__(self, base_url, message_queue_ref, stop_event_ref):
        super().__init__()
        self.base_url = base_url
        self.message_queue = message_queue_ref
        self.stop_event = stop_event_ref
        self.visited_urls = set()
        self.session = requests.Session() # 세션 유지로 성능 향상
        self.results = {
            "urls": [],
            "forms": [],
            "headers": [],
            "logs": []
        }
        self.lock = threading.Lock() # 결과 업데이트 시 충돌 방지

    def run(self):
        global _is_running
        _is_running = True
        self._send_status("Reconnaissance started.", "info")
        self.results = { # 크롤링 시작 전 결과 초기화
            "urls": [], "forms": [], "headers": [], "logs": []
        }
        self.visited_urls.clear()

        try:
            self._crawl(self.base_url)
            self._send_status("Reconnaissance completed successfully.", "success")
        except Exception as e:
            self._send_status(f"Reconnaissance failed: {e}", "error")
            logger.error(f"Reconnaissance thread error: {e}", exc_info=True)
        finally:
            _is_running = False
            # 작업이 완료되었음을 프론트엔드에 알림
            self.message_queue.put({"type": "status", "message": "completed"})
            logger.info("Reconnaissance thread finished.")


    def _log_event(self, event_type, details):
        """
        크롤링 이벤트를 로그에 기록하고 프론트엔드로 전송합니다.
        """
        timestamp = datetime.now().isoformat()
        log_entry = {
            "timestamp": timestamp,
            "source_ip": "N/A", # 크롤러 자체에서 source_ip는 웹 서버의 IP가 됨
            "attack_type": "Reconnaissance",
            "event_type": event_type,
            **details
        }
        with self.lock:
            self.results["logs"].append(log_entry)
            self.message_queue.put({"type": "log", "data": log_entry})


    def _crawl(self, url):
        """
        재귀적으로 URL을 방문하고 정보를 추출합니다.
        """
        if self.stop_event.is_set():
            self._send_status("Reconnaissance stopped by user.", "info")
            return

        parsed_url = urlparse(url)
        # 외부 도메인 크롤링 제한
        if parsed_url.netloc and parsed_url.netloc != urlparse(self.base_url).netloc:
            self._log_event("EXTERNAL_DOMAIN_SKIPPED", {"url": url, "reason": "External domain"})
            return

        # 중복 URL 방문 방지
        if url in self.visited_urls:
            return

        self.visited_urls.add(url)
        self._log_event("VISITING_URL", {"url": url})
        self.message_queue.put({"type": "url_visited", "data": url}) # 방문 URL 실시간 전송

        try:
            response = self.session.get(url, timeout=5) # 5초 타임아웃
            response.raise_for_status() # HTTP 오류가 발생하면 예외 발생

            http_uri = parsed_url.path
            if parsed_url.query:
                http_uri += f"?{parsed_url.query}"

            # UNSW-NB15 유사 필드 채우기
            url_info = {
                "full_url": url,
                "path": parsed_url.path,
                "query_params": parse_qs(parsed_url.query),
                "timestamp": datetime.now().isoformat(),
                "http_method": "GET",
                "http_uri": http_uri,
                "http_response_code": response.status_code,
                "http_response_body_length": len(response.content),
                "attack_type": "Reconnaissance"
            }
            with self.lock:
                self.results["urls"].append(url_info)
                self.message_queue.put({"type": "url", "data": url_info})
            self._log_event("URL_DISCOVERED", url_info)


            # HTTP 헤더 분석
            headers_info = {
                "url": url,
                "server": response.headers.get("Server", "N/A"),
                "x_powered_by": response.headers.get("X-Powered-By", "N/A"),
                "set_cookie": response.headers.get("Set-Cookie", "N/A"),
                "content_type": response.headers.get("Content-Type", "N/A"),
                "timestamp": datetime.now().isoformat()
            }
            with self.lock:
                self.results["headers"].append(headers_info)
                self.message_queue.put({"type": "header", "data": headers_info})
            self._log_event("HEADER_INFO", headers_info)


            # HTML 파싱 및 링크/폼 추출
            if 'text/html' in response.headers.get('Content-Type', ''):
                soup = BeautifulSoup(response.text, 'html.parser')

                # 링크 추출
                for tag in soup.find_all(['a', 'link', 'script', 'img']):
                    href = tag.get('href') or tag.get('src')
                    if href:
                        absolute_url = urljoin(url, href)
                        self._crawl(absolute_url) # 재귀적으로 크롤링

                # 폼 추출
                for form in soup.find_all('form'):
                    form_action = form.get('action')
                    absolute_action_url = urljoin(url, form_action) if form_action else url
                    form_method = form.get('method', 'GET').upper()
                    input_fields = []
                    for input_tag in form.find_all(['input', 'textarea', 'select']):
                        input_fields.append({
                            "name": input_tag.get('name', 'N/A'),
                            "type": input_tag.get('type', 'text'),
                            "value": input_tag.get('value', '')
                        })
                    form_info = {
                        "source_url": url,
                        "action_url": absolute_action_url,
                        "method": form_method,
                        "input_fields": input_fields,
                        "timestamp": datetime.now().isoformat()
                    }
                    with self.lock:
                        self.results["forms"].append(form_info)
                        self.message_queue.put({"type": "form", "data": form_info})
                    self._log_event("FORM_FOUND", form_info)

        except requests.exceptions.RequestException as e:
            self._log_event("HTTP_REQUEST_ERROR", {"url": url, "error": str(e)})
            logger.warning(f"HTTP Request Error for {url}: {e}")
        except Exception as e:
            self._log_event("PARSING_ERROR", {"url": url, "error": str(e)})
            logger.error(f"Parsing Error for {url}: {e}", exc_info=True)
        finally:
            time.sleep(0.1) # 서버 과부하 방지

    def _send_status(self, message, status_type="info"):
        """
        크롤링 상태 메시지를 프론트엔드로 전송합니다.
        """
        self.message_queue.put({"type": "status", "message": message, "status_type": status_type})
        self._log_event("STATUS_UPDATE", {"message": message, "status_type": status_type})


# --- Public Functions for controlling the crawler ---
def start_reconnaissance_crawler(target_url):
    """
    정찰 크롤링 작업을 시작합니다.
    """
    global _crawler_thread, _is_running, _stop_event, _message_queue

    if _crawler_thread and _crawler_thread.is_alive():
        logger.info("Crawler is already running.")
        return False, "Reconnaissance is already running."

    _stop_event.clear() # 정지 이벤트 초기화
    # 큐를 비워서 이전 데이터가 남지 않도록 함
    with _message_queue.mutex:
        _message_queue.queue.clear()

    _crawler_thread = ReconnaissanceCrawler(target_url, _message_queue, _stop_event)
    _crawler_thread.start()
    logger.info(f"Reconnaissance started for {target_url}")
    return True, "Reconnaissance started."

def stop_reconnaissance_crawler():
    """
    정찰 크롤링 작업을 중지합니다.
    """
    global _crawler_thread, _is_running, _stop_event
    if _crawler_thread and _crawler_thread.is_alive():
        _stop_event.set() # 정지 이벤트 설정
        logger.info("Reconnaissance stopping signal sent.")
        return True, "Reconnaissance stopping."
    else:
        logger.info("Reconnaissance is not running.")
        return False, "Reconnaissance is not running."

def is_crawler_running():
    """
    현재 크롤러가 실행 중인지 여부를 반환합니다.
    """
    global _is_running
    return _is_running