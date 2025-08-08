# Simulator/utils/logging_manager.py

import logging
import queue
import os
import time
import json
from datetime import datetime

# 스레드 간 로그 메시지를 안전하게 공유하기 위한 큐
shared_queue = queue.Queue()

# 로그 파일 저장 디렉토리
LOG_DIR = 'attack_logs'
if not os.path.exists(LOG_DIR):
    os.makedirs(LOG_DIR)

# 사용자 정의 로깅 레벨 'SUCCESS' 추가
logging.SUCCESS = 25
logging.addLevelName(logging.SUCCESS, 'SUCCESS')

def success(self, message, *args, **kwargs):
    if self.isEnabledFor(logging.SUCCESS):
        self._log(logging.SUCCESS, message, args, **kwargs)

logging.Logger.success = success # logging.Logger 클래스에 success 메서드 바인딩

class QueueHandler(logging.Handler):
    def __init__(self, log_queue):
        super().__init__()
        self.log_queue = log_queue

    # 로그 record 처리 및, 딕셔너리 형태로 큐에 삽입
    def emit(self, record):
        try:
            message = self.format(record) # 메시지 포맷팅
            # 딕셔너리 형태로 필요한 정보만 추출
            log_entry = {
                'event': 'log',
                'level': record.levelname,
                'message': message,
                'timestamp': datetime.fromtimestamp(record.created).isoformat(),
            }
            self.log_queue.put(log_entry)
        except Exception as e:
            logging.error(f"QueueHandler에서 로그 처리 중 오류 발생: {e}", exc_info=True)

"""
지정된 이름의 로거 설정 및 SSE, 파일, 콘솔 핸들러
name (str): 로거 이름
level (int): 로깅 레벨 설정. 기본값 DEBUG (Ex. DEBUG, INFO ...)
file_logging (bool): 파일 자동 로깅 여부 
"""
def setup_logger(name :str, level=logging.DEBUG, file_logging=True):
    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = False

    # 포맷터 설정
    formatter = logging.Formatter("[%(asctime)s][%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    
    # SSE 스트리밍용 큐 핸들러
    if not any(isinstance(h, QueueHandler) for h in logger.handlers):
        queue_handler = QueueHandler(shared_queue)
        queue_handler.setFormatter(formatter)
        logger.addHandler(queue_handler)

    # 파일 핸들러
    if file_logging:
        timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        filename = os.path.join(LOG_DIR, f"{timestamp}_{name.lower().replace(' ', '_')}.txt") #파일 이름
        
        if not any(isinstance(fh, logging.FileHandler) and fh.baseFilename == os.path.abspath(filename) 
                   for fh in logger.handlers):
            file_handler = logging.FileHandler(filename, encoding='utf-8')
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)

    # 콘솔 핸들러
    if not any(isinstance(handler, logging.StreamHandler) for handler in logger.handlers):
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)

    return logger

# Shared Queue에서 로그를 가져와 Client로 SSE 스트림 생성
def stream_logs_to_sse():
    while True:
        try:
            log_entry = shared_queue.get(timeout=1)
            # SSE 형식에 맞춰 JSON 데이터를 전송
            yield f"event: log\ndata: {json.dumps(log_entry, ensure_ascii=False)}\n\n"
            shared_queue.task_done()
        except queue.Empty: # 연결 유지 신호
            yield "data: keep-alive\n\n"
            time.sleep(5)
        except Exception as e:
            logging.error(f"SSE 스트림 중 오류: {e}", exc_info=True)
            yield f"event: error\ndata: {json.dumps({'message': str(e), 'source': 'SSE Stream Error'}, ensure_ascii=False)}\n\n"
            break