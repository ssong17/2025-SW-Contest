#Utils/logging_manager.py 

import logging 
import queue
import os
from datetime import datetime

shared_queue = queue.Queue()

LOG_DIR = 'attack_logs' #로그 파일 저장 디렉토리

if not os.path.exists(LOG_DIR):
    os.makedirs(LOG_DIR)

class LoggingHandler(logging.Handler): #로그를 큐에 전달
    def __init__(self, log_queue: queue.Queue):
        super().__init__()
        self.log_queue = log_queue

    def emit(self, record):
        log_entry = {
            'event': 'log',
            'name': record.name, #로그 이름
            'timestamp': record.created, #로그 생성 시간
            'level': record.levelname, #로그 레벨
            'message': self.format(record), #로그 내용
            'log_data': record.__dict__.get('log_data', {}) #커스텀 데이터
        }
        
        #log_entry + python logging 내부 필드 제외 추가
        for key, value in record.__dict__.items():
            if key not in ['name', 'levelname', 'pathname', 'lineno', 'asctime', 'message',
                           'filename', 'module', 'funcName', 'created', 'msecs', 'relativeCreated',
                           'thread', 'threadName', 'process', 'processName', 'args', 'exc_info',
                           'exc_text', 'stack_info', 'levelno', 'pathname', 'format', 'msg'] and \
               not key.startswith('_'):
                log_entry['log_data'][key] = value # 남은 키-값 쌍을 log_data에 추가

        self.log_queue.put(log_entry) #구성 된 로그를 큐에 넣기
        
#로거 설정 (파일 이름, 로그 level, 파일 로깅 설정)
def setup_logging(name: str, level=logging.INFO, file_logging=True):
    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = False

    formatter = logging.Formatter('[%(asctime)s/%(name)s]%(levelname)s-%(message)s') #로그 메시지 포맷
    
    #현재 로거에 LoggingHandler 인스턴스가 없는 경우만 추가
    if not any(isinstance(handler, LoggingHandler) for handler in logger.handlers):
        log_handler = LoggingHandler(shared_queue) #로그 핸들러 생성
        log_handler.setFormatter(formatter) #로그 핸들러 포맷 설정
        logger.addHandler(log_handler) #로거에 핸들러 추가

    #파일 핸들러 (file_logging=True에만 작동)
    if file_logging:
        timestamp = datetime.now().strftime("%Y%m%d-%H%M%S") #현재 날짜 + 시간으로 timestamp 생성
        filename = os.path.join(LOG_DIR, f"{timestamp}_{name.lower().replace(' ', '_')}.txt")
        
        file_handler = logging.FileHandler(filename, encoding='utf-8')
        file_handler.setFormatter(formatter)
        
        #파일 핸들러 추가 (중복 추가 방지)
        if not any(isinstance(fh, logging.FileHandler) and fh.baseFilename == os.path.abspath(filename) for fh in logger.handlers):
            logger.addHandler(file_handler) # 로거에 파일 핸들러를 추가

    #콘솔 핸들러
    if not any(isinstance(handler, logging.StreamHandler) for handler in logger.handlers):
        console_handler = logging.StreamHandler() #콘솔 핸들러 생성
        console_handler.setFormatter(formatter) #콘솔 핸들러 포맷 설정
        logger.addHandler(console_handler) #로거에 콘솔 핸들러 추가

    return logger