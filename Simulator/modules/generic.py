import threading
import queue
import json
import os
from typing import Dict, Any, List
from urllib.parse import urlparse

from Simulator.utils.logging_manager import setup_logger
from Simulator.utils.subprocess_runner import SubprocessRunner

logger = setup_logger(name='Generic', file_logging=True)

class Generic:
    """
    Generic 작업 수행 클래스
    """
    def __init__(self, target: str):
        self.target = target
        self.parsed_target = urlparse(self.target)
        self.host = self.parsed_target.hostname
        self.port = self.parsed_target.port or (443 if self.parsed_target.scheme == 'https' else 80)
        
        self.stop_event: threading.Event = None
        self.log_queue: queue.Queue = None
        self.pids: List[int] = []
        self.subprocess_runner: SubprocessRunner = None

    def _check_dependency(self, tool_names: List[str]) -> bool:
        dependency = True
        
        if not self.subprocess_runner:
            logger.error("SubprocessRunner가 초기화되지 않았습니다. run() 메서드가 먼저 호출되어야 합니다.")
            return False

        unique_tools = list(set(tool_names))
        
        for tool in unique_tools:
            if not self.subprocess_runner.check_tool_existence(tool):
                dependency = False
        
        return dependency

    def run(self, stop_event: threading.Event, log_queue: queue.Queue, pids: List[int], **args):
        self.stop_event = stop_event
        self.log_queue = log_queue
        self.pids = pids
        self.subprocess_runner = SubprocessRunner(logger, self.stop_event, self.log_queue, self.pids)
        
        result = {}
        types = args.get('types', [])
        
        if not self._check_dependency(types):
            return {"status": "error", "message": "필수 종속성이 충족되지 않았습니다."}
        
        if 'netcat' in types:
            result['netcat_result'] = self._netcat()

        if 'socat' in types:
            result['socat_result'] = self._socat()

        if 'rsync' in types:
            result['rsync_result'] = self._rsync()
        
        status = "success"
        failed_modules = []
        
        for module_name, res in result.items():
            if res and 'error' in res:
                status = 'failed'
                failed_modules.append(module_name)
            
        message = "모듈이 성공적으로 완료되었습니다." if status == "success" else f"다음 모듈에서 실패: {', '.join(failed_modules)}"
        logger.info(message, extra={'type': 'Generic'})

        return {"status": status, "message": message, "result": result}
    
    def _netcat(self):
        """
        Netcat을 사용하여 포트 연결을 테스트합니다.
        """
        if self.stop_event.is_set():
            return {"status": "stopped", "message": "사용자에 의해 중지되었습니다."}

        logger.info(f"Netcat 실행: {self.host}:{self.port} 연결 테스트", extra={'type': 'netcat'})
        
        # 'nc -z -v -w 1 [host] [port]' 명령어를 사용하여 포트가 열려 있는지 확인
        # -z: 데이터 전송 없이 스캔 모드, -v: 상세 출력, -w 1: 1초 타임아웃
        netcat_cmd = ["nc", "-z", "-v", "-w", "1", self.host, str(self.port)]
        
        success, stdout, stderr = self.subprocess_runner.execute_command(
            cmd=netcat_cmd, log_type="netcat"
        )
        
        if success:
            logger.info("Netcat: 연결 성공", extra={'type': 'netcat'})
            return {"status": "success", "message": f"Connection to {self.host}:{self.port} successful."}
        else:
            logger.error("Netcat: 연결 실패", extra={'type': 'netcat'})
            return {"status": "error", "message": f"Connection to {self.host}:{self.port} failed.", "details": stderr}
            
    def _socat(self):
        """
        Socat을 사용하여 TCP 릴레이를 시도합니다.
        이는 간단한 테스트이므로, 실제 데이터 전송은 포함하지 않습니다.
        """
        if self.stop_event.is_set():
            return {"status": "stopped", "message": "사용자에 의해 중지되었습니다."}

        logger.info("Socat 실행: 간단한 TCP 연결 테스트", extra={'type': 'socat'})
        
        # 'socat -t 5 - TCP:[host]:[port]' 명령어를 사용하여 TCP 연결을 시도하고 5초 후 종료
        # -t 5: 5초 타임아웃, - : stdin/stdout 사용, TCP:[host]:[port]: TCP 연결
        socat_cmd = ["socat", "-t", "5", "-", f"TCP:{self.host}:{self.port}"]
        
        success, stdout, stderr = self.subprocess_runner.execute_command(
            cmd=socat_cmd, log_type="socat"
        )
        
        if success:
            logger.info("Socat: 연결 성공", extra={'type': 'socat'})
            return {"status": "success", "message": f"Socat successfully connected to {self.host}:{self.port}."}
        else:
            logger.error("Socat: 연결 실패", extra={'type': 'socat'})
            return {"status": "error", "message": f"Socat failed to connect to {self.host}:{self.port}.", "details": stderr}

    def _rsync(self):
        """
        Rsync를 사용하여 대상 서버의 디렉터리 리스트를 가져오는 테스트를 수행합니다.
        """
        if self.stop_event.is_set():
            return {"status": "stopped", "message": "사용자에 의해 중지되었습니다."}

        if not self.host:
            logger.error("유효한 호스트 이름이 없습니다.", extra={'type': 'rsync'})
            return {"error": "No valid host for rsync."}
            
        logger.info(f"Rsync 실행: {self.host}에서 디렉터리 리스트 가져오기", extra={'type': 'rsync'})
        
        # 'rsync -r rsync://[host]/' 명령어를 사용하여 디렉터리 리스트를 가져옴
        # -r: 재귀적으로 디렉터리 스캔
        rsync_cmd = ["rsync", "-r", f"rsync://{self.host}/"]
        
        success, stdout, stderr = self.subprocess_runner.execute_command(
            cmd=rsync_cmd, log_type="rsync"
        )
        
        if success:
            dirs = [line.strip() for line in stdout.splitlines() if line.strip()]
            logger.info(f"Rsync로 발견된 디렉터리: {len(dirs)}개", extra={'type': 'rsync'})
            return {"status": "success", "directories": dirs}
        else:
            logger.error("Rsync: 연결 또는 실행 실패", extra={'type': 'rsync'})
            return {"status": "error", "message": "Rsync failed to list directories.", "details": stderr}