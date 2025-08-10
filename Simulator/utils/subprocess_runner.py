# Simulator/utils/subprocess_runner.py

import subprocess
import os
import platform
import threading
import queue
import signal

from Simulator.utils.logging_manager import setup_logger

# 이 모듈의 로거를 'Utils'로 설정합니다. 이 로거는 최종적으로 shared_queue로 메시지를 보냅니다.
utils_logger = setup_logger('Utils')

# 외부 명령어 실행, 실시간으로 결과 출력, 종료 신호 처리하는 클래스
class SubprocessRunner:
    """
    초기화 메서드
    logger_instance: 사용할 로거 인스턴스
    log_queue: 로그 메시지를 전달하기 위한 큐 (shared_queue 이용)
    active_pids: 현재 실행중인 subprocess pid 목록 
    is_os : 현재 실행 중인 OS ()
    """
    def __init__(self, logger_instance, stop_event, log_queue, active_pids):
        self.logger = logger_instance
        self.stop_event = stop_event
        self.log_queue = log_queue
        self.active_pids = active_pids
        self.is_windows_os = platform.system() == "Windows"

    # subprocess의 출력을 읽어 지정된 큐에 한 줄씩 삽입
    def _stream_output(self, pipe, q):
        for line in iter(pipe.readline, ''):
            q.put(line)
        pipe.close()
 
    def _get_wsl_username(self):
        cmd = ['wsl', 'whoami'] if self.is_windows_os else ['whoami']
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True, encoding='utf-8', timeout=5)
            return result.stdout.strip().split('\\')[-1]
        except Exception as e:
            self.logger.error(f"WSL 사용자 이름을 가져오는 데 실패했습니다: {e}", extra={'type': 'Dependency'})
            return ""
        
    """
    지정된 명령어 실행 및 실시간 출력 처리
    cmd: 명령어 + 명령어의 인자 리스트 (Ex. ['nmap', '-sV', 'localhost'])
    log_type : 로그 메시지에 붙일 태그
    """
    def execute_command(self, cmd: list, log_type: str):
        process = None
        full_cmd = ['wsl'] + cmd if self.is_windows_os else cmd
        
        try:
            # 명령어 실행 로그를 기록하여 shared_queue로 전달
            self.logger.info(f"실행한 명령어: {' '.join(full_cmd)}", extra={'type': log_type})

            process = subprocess.Popen(
                full_cmd, 
                stdout=subprocess.PIPE, 
                stderr=subprocess.PIPE, 
                text=True, 
                encoding='utf-8',
                preexec_fn=os.setsid if not self.is_windows_os else None #Linux/Unix에서만 사용 가능
            ) 
            self.active_pids.append(process.pid) # 현재 실행 중인 프로세스 목록에 PID를 추가
            
            # subprocess의 출력을 처리할 로컬 큐 생성 (stdout, stderr 분리해서 처리)
            stdout_queue = queue.Queue()
            stderr_queue = queue.Queue()

            # 실시간으로 출력을 읽기 위해 별도 thread 시작 (main 종료 시 함께 종료)
            stdout_thread = threading.Thread(target=self._stream_output, args=(process.stdout, stdout_queue), daemon=True)
            stderr_thread = threading.Thread(target=self._stream_output, args=(process.stderr, stderr_queue), daemon=True)
            stdout_thread.start()
            stderr_thread.start()
            
            stdout_lines = []
            stderr_lines = []
            
            while process.poll() is None:
                # AttackManager에서 중지 요청이 들어왔는지 감지
                if self.stop_event and self.stop_event.is_set():
                    self.logger.warning("사용자 요청으로 프로세스가 중지되었습니다.", extra={'type': log_type})
                    process.terminate()
                    process.wait(timeout=2)
                    return False, "".join(stdout_lines), "사용자 요청으로 프로세스 중지."

                # Nonblocking 방식으로 출력 로깅 (get_nowait()을 이용해 즉시 통과)
                try:
                    line = stdout_queue.get_nowait() #stdout 출력 처리
                    stdout_lines.append(line)
                    self.logger.info(line.strip(), extra={'type': log_type}) #실시간 처리 담당 로그
                except queue.Empty:
                    pass

                try: # stderr 출력 처리
                    line = stderr_queue.get_nowait()
                    stderr_lines.append(line)
                    self.logger.info(line.strip(), extra={'type': log_type}) #실시간 처리 담당 로그
                except queue.Empty:
                    pass
                
                if process.poll() is not None and stdout_queue.empty() and stderr_queue.empty():
                    break
         
            # 모든 출력이 처리될 때까지 스레드 종료를 대기.
            stdout_thread.join()
            stderr_thread.join()

            final_stdout = "".join(stdout_lines)
            final_stderr = "".join(stderr_lines)
            
            # 프로세스가 완전히 종료될 때까지 기다립니다.
            process.wait()
            
            # 리턴 코드를 확인하여 성공/실패 여부를 결정합니다.
            if process.returncode == 0:
                self.logger.debug("명령어가 성공적으로 실행되었습니다.", extra={'type': log_type})
                return True, final_stdout, final_stderr
            else:
                self.logger.error(
                    f"명령어가 리턴 코드 {process.returncode}로 실패했습니다. Stderr: {final_stderr.strip()}",
                    extra={'type': log_type}
                )
                return False, final_stdout, final_stderr

        except FileNotFoundError:
            message = f"도구를 찾을 수 없습니다: {cmd[0]}. 설치 여부 및 PATH를 확인해주세요."
            self.logger.warning(message, extra={'type': log_type})
            return False, "", message
        
        except Exception as e:
            self.logger.error(f"예상치 못한 오류가 발생했습니다: {e}", exc_info=True, extra={'type': log_type})
            if process: # 오류 발생시 프로세스 종료
                if self.is_windows_os:
                    process.terminate()
                else:
                    os.killpg(os.getpgid(process.pid), signal.SIGTERM)
            return False, "", str(e)
        finally:
            # 실행 중인 process 목록에서 pid 제거
            if process and process.pid in self.active_pids:
                self.active_pids.remove(process.pid)

    """
    which 명령어를 사용하여 사용하려는 도구(tool)가 시스템에 설치되어 있는지 확인
    tool_name: 검증할 도구(tool) 이름 (Ex. 'namp', 'gobuster')
    """
    def check_tool_existence(self, tool_name: str, env=None):
        # 1. which 명령어를 사용해 표준 경로에서 도구 찾기
        cmd = ['which', tool_name]

        try:
            subprocess.run(
                ['wsl'] + cmd if self.is_windows_os else cmd,
                check=True, 
                capture_output=True, 
                text=True,
                env=env,
                timeout=5
            )
            self.logger.debug(f"'{tool_name}' 도구가 경로에 존재합니다.")
            return True
        except Exception:
            self.logger.error(f"'{tool_name}'이 설치되어 있지 않습니다. 설치 후 다시 실행해주세요.")
            return False
            
    """
    ls 명령어를 사용하여 지정 된 파일이 존재하는지 확인
    file_path: 검증할 파일 경로 
    """
    def check_file_path(self, file_path: str):
        # 경로에 ~가 포함된 경우 처리 (사용자의 홈 디렉토리로 확장)
        if file_path.startswith('~'):
            username = self._get_wsl_username()
            if not username:
                return False
            file_path = file_path.replace('~', f'/home/{username}', 1)
        
        cmd = ['ls', file_path]
        
        try:
            subprocess.run(
                ['wsl'] + cmd if self.is_windows_os else cmd,
                check=True, 
                capture_output=True, 
                text=True,
                timeout=5
            )
            return file_path
        except Exception:
            return False
        